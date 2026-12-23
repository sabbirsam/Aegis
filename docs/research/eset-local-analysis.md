# ESET Security (local install) - architecture-level analysis

Scope: read-only, metadata-only inspection of the user's own install (ESET Security 20.0.7.0, component family
10.70.16.0, MSVC 14.44 toolchain, Windows 11). Sources: file names/sizes, PE headers, version-info strings,
imported DLL names, service/driver config (`sc qc`, CIM), directory names. No file was opened beyond PE headers
and version resources; no process was touched; no config/license/key contents were read.
Role statements marked (inferred) come from naming + imports only, not from reverse engineering.

## 1) Component map

### 1.1 Executables (all x64, all Authenticode-signed)

| File | Role | Evidence |
|---|---|---|
| ekrn.exe (5.3 MB) | Core service ("ESET Service"): hosts all protection plugins `ekrn*.dll`, owns kernel-driver comms, update, licensing | Service `ekrn`, WIN32_SHARE_PROCESS, LocalSystem, auto start, group "Base"; imports winhttp/ws2_32/crypt32/setupapi/netapi32/rpcrt4/msi/protobuflite |
| ekrnEpfw (service inside ekrn.exe) | Firewall helper service, second service in same image | Service `ekrnEpfw`, depends on BFE (Windows Filtering Engine) and `ekrn` |
| efwd.exe (5.7 MB) | "ESET Forwarder": communication forwarding service | Service `efwd`, OWN_PROCESS, NetworkService (low privilege); imports ws2_32, iphlpapi, crypt32; description "Communication Forwarding Service" (likely outbound relay so ekrn need not face the net - inferred) |
| egui.exe (9.1 MB) | Main GUI | "ESET Main GUI"; imports sciter-x.dll, gdiplus, credui, protobuflite, rpcrt4 |
| eguiProxy.exe | GUI proxy / tray-notification host, runs per user | Observed running; imports sciter-x |
| ecls.exe | Command-line scanner | Description; tiny imports (advapi32, ole32, ws2_32): thin IPC client of ekrn (inferred) |
| ecmd.exe / ecmds.exe | Management command-line interface (GUI-subsystem and console variants) | Descriptions; identical import sets |
| eServiceHost.exe | Host for "service-host" plug-ins (DLLs exporting `ServiceHostSetup/Teardown/GetServicesSync/IsStopPermitted`) | Observed running in user session; 2 imports; the exports are on eDownloader, eUsers, npu_service, eAudioCaptureNotifier |
| eeclnt.exe | "Elevated Client": performs privileged actions for the GUI | Description; 2 imports |
| eComServer.exe | Out-of-proc COM server | Description; ole32 |
| eCapture.exe | Capture helper (screen/audio; anti-theft related, inferred) | Description; pairs with eAudioCaptureNotifier.dll |
| eOppFrame.exe | Online Payment Protection frame/host window | Observed running; description |
| BrowserPrivacyAndSecurity.exe | Browser privacy and security helper | Description; ProgramData `OPP\BrowserPrivacyAndSecurity` has per-browser json |
| SysInspector.exe | System inspector (diagnostic snapshot tool) | Description; sciter; paired module em009 |
| CertImporter-1719.exe | Imports ESET root CA for SSL/TLS filtering | Description; imports crypt32 |

### 1.2 ekrn plugins and supporting DLLs

Each `ekrnX.dll` exports `NODIoctl` and `NODIoctlV2` (uniform plugin control entry points, ABI versioned).

| File | Role | Evidence |
|---|---|---|
| ekrnAmon.dll | AMON = real-time file system protection (user-mode half) | "Amon Service"; setupapi/cfgmgr imports; kernel twin eamonm |
| ekrnDmon.dll + DMON.dll | Document monitor; DMON.dll is a COM DLL (x86+x64) loaded into Office | "Document Scanner DLL"; exports DllGetClassObject |
| ekrnDevmon.dll | Device control (USB/removable) | imports fltlib.dll, cfgmgr32; drivers edevmon/edevmonm |
| ekrnHips.dll | HIPS (rules, self-defense, memory scanning - inferred) | "HIPS Service"; ProgramData HipsRules.bin |
| ekrnEpfw.dll | Personal firewall | ws2_32, crypt32, setupapi, secur32; drivers epfw/epfwwfp |
| ekrnScan.dll | On-demand/scheduled scan service | "Scan Service" |
| ekrnUpdate.dll, updater.dll, eDownloader.dll | Update orchestration, update engine (54 exports), downloader | crypt32 (signature verify), ws2_32, mpr (UNC mirrors), msi |
| ekrnMailPlugins.dll, eplgOutlook.dll, eplgOE.dll | Email protection + client add-ins | eplgOE exports `InjectDll`; eplgOutlook is a COM add-in |
| ekrnScriptMon.dll | "Browser Monitor" (script/browser content) | description |
| ekrnWebControl.dll | Web control (URL category blocking) | description |
| ekrnParental.dll | Parental control | description |
| ekrnOPP.dll | Online Payment Protection service | "OPP Service"; driver ekbdflt |
| ekrnAntitheft.dll | Anti-theft | name; eCapture |
| ekrnEdtd.dll | Dynamic Threat Defense (cloud sandbox channel) | description |
| ekrnCerberus.dll, ekrnDemeter.dll | Internal services; function unclear | only CRT/registry imports |
| ekrnEcp.dll, ekrnEpns.dll, ekrnIPM.dll | ECP (unclear), push notifications, in-product messaging | descriptions |
| ekrnLicensing.dll | Licensing (not inspected further) | description |
| eUsers.dll, eTpComm.dll | Users wrapper; third-party communication | descriptions |
| npu_service.dll (21 MB) | "Augur NPU service": ML inference on an NPU | exports `create_plugin_engine_NPU`; pairs with em062 |
| *Lang.dll (x86, resource-only) | Per-feature localisation; every ekrnX/eguiX has an XLang twin | zero imports; cfgres.dll likewise |
| edb.dll | Database access layer, single export `GetDbInterface` | description |
| ProtobufLite.dll | ESET-built Protocol Buffers Lite runtime (1412 exports) | imported by ekrn, egui, plugins |
| shellExt.dll + EsetContextMenu.msix | Explorer context menu (classic and Win11 packaged) | exports DllGetActivationFactory |
| eamsi.dll | AMSI provider (COM) | exports DllGetClassObject; marked BETA |
| ebehmoni.dll / ebehmonl.dll | Deep Behavioral Inspection: monitor + loader/trampoline | monitor imports only ntdll; loader exports LoadContext/LoadDllHot/LoadDllCold/LoadDllColdTrampoline; 32 and 64-bit copies |
| eOppBrowser.dll | OPP protected-browser in-process DLL (x86+x64) | 34 exports, ntdll-only imports |
| eguiX.dll (Activation, Amon, Antitheft, Demeter, Devmon, Dmon, Epfw, Epfwp, Hips, IPM, MailPlugins, OnlineHelp, Parental, Scan, Update) | One GUI plugin per feature, each exports `PluginExtProc` | imports sciter-x |
| InstSuppEx.dll | Installer support extension (exports `Magic001..004`) | description |
| windowsperformancerecordercontrol.dll | Microsoft WPR control library (trace capture) | MS-signed |
| msvcp140*, vcruntime140*, concrt140 | Private MSVC 14.44.35211 runtime | MS-signed |
| sciter-x.dll (4.2 MB) | Sciter HTML/CSS/script UI engine | CompanyName Terra Informatica Software |

### 1.3 Kernel drivers (Drivers/<name>/ .sys .inf .cat; installed via DriverStore)

| Driver | Type / start | Role | Evidence |
|---|---|---|---|
| eamonm.sys | FS minifilter, SYSTEM_START, group "FSFilter Anti-Virus", dep FltMgr | Real-time file system monitor | imports fltmgr.sys |
| edevmonm.sys | Minifilter | "ESET filesystem blocker driver" (device-control blocking) | imports fltmgr.sys |
| edevmon.sys | Kernel driver, BOOT_START, group "PNP Filter" | Device monitor | ntoskrnl only |
| eelam.sys | ELAM, BOOT_START, group "Early-Launch" (17 KB) | Early-launch anti-malware | description; group |
| ehdrv.sys | Kernel driver, SYSTEM_START (372 KB, largest) | "Helper driver": likely process/image/registry callbacks and self-defense (inferred; callback APIs live in ntoskrnl so they are not visible as imports) | description |
| ekbdflt.sys | Keyboard class filter, AUTO_START | OPP keyboard filter | description |
| epfw.sys | NDIS/Streams, group "Streams Drivers" | Firewall driver | imports ndis.sys, fwpkclnt.sys |
| epfwwfp.sys | WFP callouts, group NDIS, dep Tcpip | Firewall WFP callouts | imports fwpkclnt.sys, ndis.sys |

All carry .cat catalog signatures and Authenticode certificate tables.

### 1.4 Engine modules (Modules\emNNN_64\<build>\emNNN_64.dll)

33 module folders. Every DLL exports `module_init_entry` (exception: em021 Horus exports 216 functions).
`*k_64` files are native-subsystem (kernel-side) flavours. Descriptions come from version resources.

| ID | Description | Size | Note |
|---|---|---|---|
| em000 / em000k | Loader module | 55-227 KB | bootstrapper |
| em001 | Perseus | 4.9 MB | function unknown |
| em002 | Engine | 153 MB | main scan engine + data (has `.raw` twin of equal size) |
| em003 | Archives | 5.7 MB | |
| em004 | Heuristic | 7.4 MB | |
| em005 | Cleaner | 1.7 MB | disinfection |
| em006 / em034 | Antistealth / helper | 0.3 / 0.8 MB | |
| em008 / em008k | Epfw (firewall) | 1.5 / 0.4 MB | user + kernel flavour |
| em009 | SysInspector | 5.2 MB | |
| em017 | Resource | 23 MB | |
| em018 / em018k | HIPS | 5.0 / 0.5 MB | user + kernel flavour |
| em019 | Protoscan | 2.0 MB | protocol scanner |
| em020 | Parental | 0.25 MB | |
| em021 | Horus | 7 MB | reputation/cloud lookup client (inferred) |
| em022 | DB | 1.2 MB | |
| em023 | Pegasus | 117 MB (+ .raw twin) | second big data/engine module |
| em024 | Iris | 2.7 MB | unknown |
| em035 | Online payment protection | 6.7 MB | |
| em039 | Config engine | 9.8 MB | |
| em042 | Network protection | 2.2 MB | |
| em044 | Routerchecker | 0.5 MB | |
| em045 | SSL | 7.9 MB | TLS filtering |
| em046 | Connected Home Monitor | 0.7 MB | |
| em047 | Statistics | 0.3 MB | |
| em048 | Deep Behavioral Inspection | 2.8 MB | pairs with ebehmoni/l |
| em049 | Horus database | 3.5 MB | |
| em050 | Augur | 26 MB | ML (inferred) |
| em051 | Security Center handler | 0.3 MB | |
| em062 | augur_npu | 22 MB | pairs with npu_service |

Some folders hold two build numbers side by side (em000, em017, em045); em045 and em062 have an extra `00` subfolder.

## 2) Process / service / driver architecture

```
       Ring 0                                       Ring 3
 eelam   (ELAM, boot)             ekrn.exe  (LocalSystem service; plugin host + IPC hub)
 edevmon (PnP filter, boot)         ekrnAmon ekrnDmon ekrnDevmon ekrnHips ekrnEpfw ekrnScan
 eamonm  (FS minifilter)  <---->    ekrnUpdate ekrnOPP ... ; loads Modules\emNNN_64 via em000
 edevmonm(FS minifilter)            ekrnEpfw service (second service in ekrn.exe, dep BFE)
 ehdrv   (helper driver)                   |                         |
 epfw / epfwwfp (NDIS + WFP)        efwd.exe (NetworkService)   eServiceHost.exe (user ctx)
 ekbdflt (keyboard filter)            communication forwarder     eDownloader, eUsers, npu_service

 user session: egui.exe + eguiProxy.exe (Sciter UI, eguiX plugins)   eeclnt.exe (elevated helper)
 on demand:    ecls / ecmd(s)  SysInspector  eOppFrame  eCapture
 injected:     ebehmonl+ebehmoni (DBI), eOppBrowser, DMON.dll (Office), eplgOutlook/eplgOE, shellExt
```

How they probably talk (inferred; no handles, traffic or ports inspected):
- Kernel to ekrn: minifilter communication ports (ekrnDevmon imports fltlib.dll; ekrnAmon likely the same for eamonm) and
  DeviceIoControl for ehdrv/epfw/epfwwfp.
- Plugin to core: uniform C ABI (`NODIoctl`/`NODIoctlV2`), so ekrn is a plugin host with versioned plugin contract.
- GUI/CLI to ekrn: protobuf messages (protobuflite in ekrn, egui, plugins) over RPC/pipe/ALPC (rpcrt4 imported by both
  ekrn and egui). ecls/ecmd have almost no imports, consistent with thin clients. eeclnt provides elevation.
- Privilege split: ekrn LocalSystem; efwd NetworkService; GUI as user.
- Service-host plug-in contract (`ServiceHost*` exports) hosted by eServiceHost.exe gives out-of-process isolation.
- Module system: em000 loader loads other emNNN_64 modules via `module_init_entry`; module version = folder name, so
  updates drop a new build folder beside the old one (rollback friendly).
- Self-protection: everything signed; ELAM at boot; HIPS/ehdrv self-defense (inferred).
- ekrn.exe itself was not visible in Get-Process (protected); not touched.

## 3) Protection modules (inferred from names)

| Layer | Components | Mechanism |
|---|---|---|
| Real-time file system (AMON) | eamonm.sys, ekrnAmon, em002/003/004/005 | minifilter callbacks, scan requests to user mode |
| Document (DMON) | ekrnDmon, DMON.dll | COM DLL inside Office |
| Web/protocol | em019 Protoscan, em042, em045 SSL, epfwwfp, ekrnScriptMon | WFP traffic inspection, TLS interception with ESET root CA (CertImporter, `protoscan\endCertStore`) |
| Email | ekrnMailPlugins, eplgOutlook, eplgOE | protocol filter + client add-ins |
| Script/AMSI | eamsi.dll | AMSI COM provider |
| HIPS / self-defense | ekrnHips, ehdrv, em018/em018k, HipsRules.bin | rules engine, user + kernel flavour |
| Deep Behavioral Inspection | ebehmoni/ebehmonl, em048 | in-process monitoring (ntdll-level) |
| Device control | edevmon, edevmonm, ekrnDevmon | PnP filter + blocking minifilter |
| Firewall | epfw, epfwwfp, ekrnEpfw, em008, em044, em046 | NDIS + WFP, router checker, home monitor |
| Online payment (OPP) | eOppFrame, eOppBrowser, ekbdflt, ekrnOPP, em035 | protected browser + keyboard filter |
| Anti-stealth | em006, em034 | rootkit/hidden object detection |
| Cloud / ML | em021 Horus, em049, em050 Augur, em062, npu_service, ekrnEdtd | reputation, ML on CPU/NPU, sandbox upload |
| Others | ekrnParental, ekrnWebControl, ekrnAntitheft, ProgramData Antispam | secondary features |

## 4) Scan / quarantine / update / firewall / ransomware / behavior evidence

- Scan: ekrnScan, eguiScan, ecls, with em002 Engine, em003 Archives, em004 Heuristic, em005 Cleaner. ProgramData
  `ScanCache\<engine build>\*.ahc` (300 files, ~67 MB): by extension looks like a per-file already-checked cache (inferred).
- Quarantine: no malware quarantine folder exists under ProgramData in this install; only `Antispam\quarantine` (spam).
  Real quarantine location is undetermined (likely created on first use, or stored elsewhere).
- Update: `Updfiles\*.nup` (60 files, ~305 MB) named `emNNN_64_l<level>_<YYYYMMDDhhmmss>.dll.nup`; level l0/l1/l2
  per module (l0 = base, higher = smaller files, so probably delta/incremental levels - inferred from sizes).
  Plus `.ver`, `.signed`, `.o2`, `.default` metadata and mirror folders (update.eset.com, um15.eset.com,
  repository.eset.com, `component`). Extracted module DLLs then live in Modules\emNNN_64\<build>\. `.nup` = update package.
  Note the user's brief mentioned .nup/.dat in Modules: Modules contains only extracted `.dll` (and a few `.raw`);
  `.nup` lives in ProgramData\Updfiles.
- Firewall: epfw (NDIS) + epfwwfp (WFP) + ekrnEpfw + em008; state `epfwdata.bin`, `EpfwPe.dat`, `homenet.dat`, `dnscache.dat`.
- Ransomware: no dedicated ransomware-shield binary. Logs `folderprot.dat`, `hipslog.dat`, `bpplog.dat` and
  `HipsRules.bin` suggest rule-based protection inside HIPS/DBI. "OPP" in this product = Online Payment Protection
  (banking), not ransomware.
- Behavior monitor: ebehmoni (monitor), ebehmonl (loader with hot/cold load and trampoline), em048 module.
- Statistics/telemetry: em047, `Stats\` dat/csv.
- Naming key: ekrn = ESET kernel (core service); egui = GUI; ecls = command-line scanner; ecmd = command interface;
  efwd = Forwarder; eeclnt = Elevated Client; eamsi = AMSI; ebehmon = behavior monitor (l = loader, i = inspector);
  eplg = email plugin; eOpp = online payment protection; ekrnX/eguiX = service/GUI half of feature X; *Lang =
  localisation; emNNN = engine module N (k suffix = kernel flavour); feature codenames Amon (on-access), Dmon
  (document), Devmon (device), Epfw (firewall); Perseus/Iris/Cerberus/Demeter/Pegasus roles not determinable.

## 5) Technology stack

- Language: C++ (MSVC, linker 14.44, some modules 14.51), bundled MSVC runtime incl. atomic_wait/codecvt (C++20-era). Rich headers present. Drivers: x64 WDK.
- UI: Sciter (HTML/CSS engine) with one GUI plugin DLL per feature; GDI+, credui; WinRT-packaged (msix) context menu plus classic shell extension.
- Serialization/IPC: Protocol Buffers Lite (own build), Windows RPC runtime.
- API categories seen in static imports: networking (ws2_32, winhttp, iphlpapi, urlmon), crypto (crypt32), device
  (setupapi, cfgmgr32), security/user (secur32, netapi32, userenv), MSI, COM/OLE, registry, fltlib (minifilter comms),
  raw ntdll (hook DLLs). Plugin DLLs have tiny import tables, so most APIs are probably resolved dynamically.
  No static imports of AMSI/ETW/WFP user-mode libs (those appear only on the kernel side, fwpkclnt.sys).
- Driver types: FS minifilter, PnP filter, keyboard class filter, ELAM, NDIS, WFP callouts, helper driver.
- Patterns: plugin hosts with tiny C ABIs (`NODIoctl`, `module_init_entry`, `PluginExtProc`, `ServiceHost*`);
  GUI/service/forwarder privilege split; 32+64-bit hook DLL pairs (x86 folder); side-by-side module versions;
  incremental `.nup` updates; private signed CRT; everything signed.
- Obfuscated export names (`Magic001..004`) in installer helper.

## 6) Data folder (C:\ProgramData\ESET\ESET Security) - names only

| Dir / file | Purpose (inferred) |
|---|---|
| Updfiles\ (~313 MB) | `.nup` packages, `.ver`/`.signed` manifests, per-mirror folders |
| ScanCache\ (~67 MB) | `.ahc` scan cache, subfolder by engine build |
| Logs\ (`eScan`) | proprietary `.dat` logs: audit, ailog, bpplog, devctrllog, epfwlog, folderprot, hipslog, lasthit |
| Audit\ | rotated `.gz` audit archives |
| Antispam\ (`quarantine`) | `.db`/`.map` lists, spam quarantine |
| OPP\BrowserPrivacyAndSecurity | per-browser json (chrome, firefox, msedge) |
| pico\ | 69 small `.pic` files (purpose unclear) |
| protoscan\ (`endCertStore`) | protocol scanner state + TLS filter certificate store (key files skipped) |
| Stats\ | `.dat`/`.csv` statistics |
| License\ | licence files (skipped) |
| Charon\ | `CACHE.NDB` (purpose unclear) |
| Installer\ | cached MSIs: main product (68 MB) + an encryption add-on installer (for repair) |
| backup\ | `db.xml` |
| cache\, Diagnostics\ECP, RR\ | empty |
| Top-level files | `local.db` (14 MB), `HipsRules.bin`, `epfwdata.bin`, `EpfwPe.dat`, `homenet.dat`, `pns.dat`, `scb2.dat`, `dnscache.dat`, `versions.csv`, `registryFileStorage_global{A,B}.cfg`, TLS-filter key/cert files (skipped) |

## 7) Design lessons for a clean-room open reimplementation

1. Split by privilege: SYSTEM core, NetworkService-level network helper, per-user UI, small elevation helper.
2. Plugin host with a tiny stable C ABI (one control entry point plus versioned variant) so features update independently.
3. Paired service/GUI halves per feature and one protobuf-style IPC schema shared by GUI, CLI and remote management; CLI as a thin client.
4. Engine as numbered downloadable modules with per-build folders, side-by-side versions, signed manifests, delta levels, rollback; update service separate from scanner.
5. Minimal kernel footprint: minifilter + WFP callouts + (optional) ELAM; decisions and heavy scanning in user mode over a filter communication port. Driver signing (attestation/WHQL) is a hard prerequisite on modern Windows; develop in a VM with test signing.
6. Hash-based scan cache keyed by engine version; invalidate on update.
7. Behavior monitoring via small dependency-free monitor DLL with loader/trampoline split and 32/64-bit builds; consider ETW and kernel callbacks as less invasive options.
8. AMSI provider for scripts; register with Windows Security Center.
9. Ransomware/HIPS as rule evaluation over file/process events, per-feature logs.
10. Ship private signed runtimes; sign all binaries; separate localisation resources.
11. UI via an embeddable HTML engine (WebView2/Tauri/Qt as open options); one UI plugin per feature.
12. One data root with feature subfolders: binary logs, gz-rotated audit, caches, config, per-mirror update storage.
13. Test with EICAR/benign samples only.

## 8) Skipped / undetermined

- Skipped by rule: licence/activation data, TLS key/cert files, contents of every ProgramData file (names, sizes,
  extensions only), `.nup` and module data, detection data, strings in binaries beyond version-resource fields, the protected ekrn process.
- Not done: disassembly, per-API import listing (only DLL names/categories), ETW/WFP provider enumeration, registry inspection,
  minifilter altitude query (`fltmc`), handle/ALPC/port inspection, network capture.
- Unresolved: meaning of Perseus, Iris, Cerberus, Demeter, Charon, pico, ECP; location of malware quarantine; actual IPC
  transport; the `.raw` twins beside em002/em023 DLLs; the `00` subfolders; confirmation that `.nup` levels are deltas.
- Scheduled tasks: no ESET tasks exist in Task Scheduler (only an unrelated Windows task matched the filter); ESET likely schedules inside ekrn.
