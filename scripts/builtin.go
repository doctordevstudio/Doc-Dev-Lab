package scripts

// BuiltinScripts returns the pre-installed Frida (v16+17) and Python toolkits.
// All scripts avoid JS template backticks so they embed cleanly inside Go raw literals
// and remain easy to target with exact Find-and-Replace edits.
func BuiltinScripts() []Script {
	return []Script{
		{
			ID:          "frida_universal_diag.js",
			Category:    "frida",
			Language:    "javascript",
			Title:       "Universal Crash, Kill & Anti-Tamper Telemetry (Frida 16+17)",
			Description: "Catches native crashes (SIGTRAP/brk, SIGSEGV, SIGABRT), libc exit/kill/abort, watchdog pthread_create, dlopen, suspicious openat probes, localhost port scans, and Java exceptions/kills with ART noise filtering and unbuffered crash-safe logging.",
			Tags:        []string{"diagnostic", "crash", "anti-tamper", "native", "java", "frida17", "watchdog"},
			Content:     fridaUniversalDiagJS,
		},
		{
			ID:          "frida_native_jni_ssl_trace.js",
			Category:    "frida",
			Language:    "javascript",
			Title:       "Universal Native ART JNI & TLS/SSL Tracer",
			Description: "Works across all Android versions even if Frida's Java bridge fails. Hooks libart.so RegisterNatives + NewStringUTF and native OpenSSL/BoringSSL/mbedTLS traffic to expose hidden native APIs, network checks, and error strings.",
			Tags:        []string{"native", "jni", "openssl", "boringssl", "ssl", "network", "universal"},
			Content:     fridaNativeJniSslTraceJS,
		},
		{
			ID:          "frida_ssl_unpin.js",
			Category:    "frida",
			Language:    "javascript",
			Title:       "Universal Java + Native SSL Unpinner",
			Description: "Bypasses Java SSL pinning (TrustManagerImpl, SSLContext, OkHttp3, WebViewClient, HttpsURLConnection) and native OpenSSL/BoringSSL certificate verification callbacks safely.",
			Tags:        []string{"ssl", "unpin", "tls", "okhttp", "conscrypt", "native"},
			Content:     fridaSslUnpinJS,
		},
		{
			ID:          "frida_anti_tamper_patch.js",
			Category:    "frida",
			Language:    "javascript",
			Title:       "Runtime Native Watchdog Neutralizer & Response Spoofer Template",
			Description: "AI-customizable template (edit config constants via Find-and-Replace) to disassemble offsets around PC/LR, NOP bl calls via Memory.patchCode, redirect brk traps to pthread_exit(0), and spoof HTTP size/integrity responses.",
			Tags:        []string{"bypass", "patch", "brk", "watchdog", "arm64", "spoof", "template"},
			Content:     fridaAntiTamperPatchJS,
		},
		{
			ID:          "frida_runtime_unpacker.js",
			Category:    "frida",
			Language:    "javascript",
			Title:       "Universal Runtime DEX, Native Asset & Script Unpacker",
			Description: "Dumps dynamically loaded in-memory DEX bytebuffers (InMemoryDexClassLoader/DexClassLoader), decrypted scripting buffers (Lua/JS engines), and runtime-unpacked files across packed or encrypted APKs.",
			Tags:        []string{"dex", "unpacker", "dumper", "decryption", "packer", "universal"},
			Content:     fridaRuntimeUnpackerJS,
		},
		{
			ID:          "py_elf_analyzer.py",
			Category:    "python",
			Language:    "python",
			Title:       "Zero-Dep ELF64/32 Analyzer, Offset Mapper & Safe Binary Patcher",
			Description: "Parses PT_LOAD segments to map runtime module+0xoffset to exact file offsets, filters OpenSSL/cURL symbol noise, extracts suspicious strings, and applies verified byte patches with automatic .bak backups.",
			Tags:        []string{"elf", "native", "so", "arm64", "patcher", "vaddr"},
			Content:     pyElfAnalyzer,
		},
		{
			ID:          "py_resource_sanitizer.py",
			Category:    "python",
			Language:    "python",
			Title:       "Global aapt2 values*/*.xml Resource Sanitizer",
			Description: "Fixes malformed non-reference <xml>, <layout>, <menu>, <raw>, <anim> entries in res/values*/*.xml (replacing invalid literals with @null) so apktool b + aapt2 compiles cleanly across obfuscated/older APKs.",
			Tags:        []string{"aapt2", "apktool", "resources", "xml", "build-fix"},
			Content:     pyResourceSanitizer,
		},
		{
			ID:          "py_smali_triage.py",
			Category:    "python",
			Language:    "python",
			Title:       "Static Harmful-Behavior & Anti-Tamper Smali Triage Scanner",
			Description: "Scans app smali (excluding androidx/kotlin/google libraries) for harmful patterns (screen pinning startLockTask, forced volume loops, accessibility/admin abuse, hidden DEX) and protections (root, emulator, frida, debug, signature).",
			Tags:        []string{"static", "triage", "malware", "smali", "root", "signature", "pinning"},
			Content:     pySmaliTriage,
		},
	}
}

const fridaUniversalDiagJS = `'use strict';

// ============================================================
// CONFIG (Modify via Find-and-Replace as needed)
// ============================================================
const PRIMARY_DIR = "/storage/emulated/0/DocDevLab/telemetry";
const BLOCK_KILL  = false;
const LOG_TAG     = "DocDevDiag";

// ============================================================
// FRIDA 16 + 17 COMPATIBLE EXPORT RESOLVER
// ============================================================
function findExport(modName, symName) {
    try {
        if (modName) {
            const m = Process.findModuleByName(modName);
            if (m && typeof m.findExportByName === "function") {
                const a = m.findExportByName(symName);
                if (a) return a;
            }
        }
        if (typeof Module.findGlobalExportByName === "function") {
            return Module.findGlobalExportByName(symName);
        }
        if (typeof Module.findExportByName === "function") {
            return Module.findExportByName(modName || null, symName);
        }
    } catch (_) {}
    return null;
}

// ============================================================
// CRASH-SAFE UNBUFFERED LOGGER (libc + logcat + console)
// ============================================================
const _fopen  = new NativeFunction(findExport("libc.so", "fopen"),  "pointer", ["pointer", "pointer"]);
const _fread  = new NativeFunction(findExport("libc.so", "fread"),  "size_t",  ["pointer", "size_t", "size_t", "pointer"]);
const _fputs  = new NativeFunction(findExport("libc.so", "fputs"),  "int",     ["pointer", "pointer"]);
const _fflush = new NativeFunction(findExport("libc.so", "fflush"), "int",     ["pointer"]);
const _fclose = new NativeFunction(findExport("libc.so", "fclose"), "int",     ["pointer"]);
const _mkdir  = new NativeFunction(findExport("libc.so", "mkdir"),  "int",     ["pointer", "int"]);

const _androidLogAddr = findExport("liblog.so", "__android_log_write");
const _androidLog = _androidLogAddr
    ? new NativeFunction(_androidLogAddr, "int", ["int", "pointer", "pointer"])
    : null;

function readPackageName() {
    try {
        const fp = _fopen(Memory.allocUtf8String("/proc/self/cmdline"), Memory.allocUtf8String("rb"));
        if (fp.isNull()) return "unknown_pkg";
        const buf = Memory.alloc(256);
        const n = _fread(buf, 1, 255, fp);
        _fclose(fp);
        if (n <= 0) return "unknown_pkg";
        buf.add(Math.min(255, n.valueOf ? n.valueOf() : Number(n))).writeU8(0);
        const raw = (buf.readCString() || "unknown_pkg").split(":")[0];
        return raw.replace(/[^a-zA-Z0-9._-]/g, "_");
    } catch (_) {
        return "unknown_pkg";
    }
}

function mkdirp(dirPath) {
    const parts = dirPath.split("/").filter(Boolean);
    let cur = "";
    for (let i = 0; i < parts.length; i++) {
        cur += "/" + parts[i];
        try { _mkdir(Memory.allocUtf8String(cur), 0o777); } catch (_) {}
    }
}

const PKG = readPackageName();
const START_MS = Date.now();
const TS = new Date().toISOString().replace(/[:.]/g, "-");
let logFp = ptr(0);
let activeLogPath = "NONE (console+logcat only)";

function initLogFile() {
    const candidates = [
        PRIMARY_DIR,
        "/storage/emulated/0/Android/data/" + PKG + "/files/docdev_telemetry",
        "/data/user/0/" + PKG + "/files/docdev_telemetry",
        "/data/data/" + PKG + "/files/docdev_telemetry"
    ];
    for (let i = 0; i < candidates.length; i++) {
        const dir = candidates[i];
        mkdirp(dir);
        const full = dir + "/" + PKG + "_" + TS + ".log";
        const fp = _fopen(Memory.allocUtf8String(full), Memory.allocUtf8String("a"));
        if (!fp.isNull()) {
            logFp = fp;
            activeLogPath = full;
            return;
        }
    }
}

function logLine(tag, msg) {
    const dt = String(Date.now() - START_MS).padStart(6, " ");
    const line = "[+" + dt + "ms] [" + tag + "] " + msg;
    try { console.log(line); } catch (_) {}
    if (_androidLog) {
        try {
            _androidLog(4, Memory.allocUtf8String(LOG_TAG), Memory.allocUtf8String(line));
        } catch (_) {}
    }
    if (!logFp.isNull()) {
        try {
            _fputs(Memory.allocUtf8String(line + "\n"), logFp);
            _fflush(logFp);
        } catch (_) {}
    }
}

// ============================================================
// BACKTRACE & MODULE FORMATTING
// ============================================================
function fmtAddr(address) {
    const mod = Process.findModuleByAddress(address);
    let symName = "";
    try {
        const sym = DebugSymbol.fromAddress(address);
        if (sym && sym.name) symName = " (" + sym.name + ")";
    } catch (_) {}
    if (mod) {
        return mod.name + "+0x" + address.sub(mod.base).toString(16) + symName;
    }
    return String(address) + symName;
}

function nativeBacktrace(ctx) {
    try {
        let bt = Thread.backtrace(ctx, Backtracer.ACCURATE);
        if (!bt || bt.length === 0) bt = Thread.backtrace(ctx, Backtracer.FUZZY);
        return bt.slice(0, 12).map(function (a) { return "    " + fmtAddr(a); }).join("\n");
    } catch (e) {
        return "    <backtrace error: " + e + ">";
    }
}

function javaBacktrace() {
    try {
        const Log = Java.use("android.util.Log");
        const Exc = Java.use("java.lang.Exception");
        const trace = Log.getStackTraceString(Exc.$new());
        return trace.split("\n").slice(1, 14).map(function (l) { return "    " + l.trim(); }).join("\n");
    } catch (_) {
        return "    <java stack unavailable>";
    }
}

// ============================================================
// 1. NATIVE CRASH / SIGNAL HANDLER (Filters ART .oat/.odex noise)
// ============================================================
function installExceptionHandler() {
    Process.setExceptionHandler(function (details) {
        const mod = Process.findModuleByAddress(details.address);
        const mname = mod ? mod.name : "";
        if (details.type === "access-violation" &&
            details.memory && String(details.memory.address) === "0x0" &&
            /\.(oat|odex)$/.test(mname)) {
            return false;
        }
        let lrInfo = "";
        try {
            if (details.context && details.context.lr) {
                lrInfo = " lr=" + fmtAddr(details.context.lr);
            }
        } catch (_) {}
        logLine("NATIVE-CRASH",
            "type=" + details.type +
            " addr=" + fmtAddr(details.address) +
            lrInfo +
            " mem=" + (details.memory ? JSON.stringify(details.memory) : "none") + "\n" +
            nativeBacktrace(details.context)
        );
        return false;
    });
}

// ============================================================
// 2. NATIVE PROCESS TERMINATION HOOKS
// ============================================================
function hookNativeKills() {
    ["exit", "_exit", "_Exit"].forEach(function (fn) {
        const addr = findExport("libc.so", fn);
        if (!addr) return;
        Interceptor.attach(addr, {
            onEnter: function (args) {
                const code = args[0].toInt32();
                logLine("NATIVE-KILL", fn + "(status=" + code + ")\n" + nativeBacktrace(this.context));
            }
        });
    });

    const abortAddr = findExport("libc.so", "abort");
    if (abortAddr) {
        Interceptor.attach(abortAddr, {
            onEnter: function () {
                logLine("NATIVE-KILL", "abort()\n" + nativeBacktrace(this.context));
            }
        });
    }

    const killAddr = findExport("libc.so", "kill");
    if (killAddr) {
        Interceptor.attach(killAddr, {
            onEnter: function (args) {
                const pid = args[0].toInt32();
                const sig = args[1].toInt32();
                if (sig === 0) return;
                logLine("NATIVE-KILL", "kill(pid=" + pid + ", sig=" + sig + ")\n" + nativeBacktrace(this.context));
                if (BLOCK_KILL) args[1] = ptr(0);
            }
        });
    }

    const tgkillAddr = findExport("libc.so", "tgkill");
    if (tgkillAddr) {
        Interceptor.attach(tgkillAddr, {
            onEnter: function (args) {
                const tgid = args[0].toInt32();
                const tid = args[1].toInt32();
                const sig = args[2].toInt32();
                if (sig === 0) return;
                logLine("NATIVE-KILL", "tgkill(tgid=" + tgid + ", tid=" + tid + ", sig=" + sig + ")\n" + nativeBacktrace(this.context));
                if (BLOCK_KILL) args[2] = ptr(0);
            }
        });
    }

    const raiseAddr = findExport("libc.so", "raise");
    if (raiseAddr) {
        Interceptor.attach(raiseAddr, {
            onEnter: function (args) {
                const sig = args[0].toInt32();
                if (sig === 0) return;
                logLine("NATIVE-KILL", "raise(sig=" + sig + ")\n" + nativeBacktrace(this.context));
                if (BLOCK_KILL) args[0] = ptr(0);
            }
        });
    }
}

// ============================================================
// 3. NATIVE PROBES (dlopen, pthread_create, openat, port scans)
// ============================================================
const WATCH_PATH_RE = new RegExp(
    "(/proc/(self|[0-9]+)/(maps|status|stat|fd|task|cmdline|wchan|mounts)|" +
    "base\\.apk|META-INF|\\.RSA|\\.DSA|\\.EC|oat/|\\.odex|\\.vdex|" +
    "/su\\b|magisk|ksu|apatch|busybox|supersu|daemonsu|" +
    "frida|gadget|gum-js|xposed|lsposed|riru|zygisk|" +
    "qemu|goldfish|ranchu|genymotion|vbox|/data/local/tmp)",
    "i"
);

function hookNativeProbes() {
    ["android_dlopen_ext", "dlopen"].forEach(function (fn) {
        const addr = findExport(null, fn);
        if (!addr) return;
        Interceptor.attach(addr, {
            onEnter: function (args) {
                this.path = args[0].isNull() ? "" : args[0].readCString();
                if (this.path && this.path.indexOf("/system/") === -1 && this.path.indexOf("/apex/") === -1) {
                    logLine("DLOPEN", fn + "(\"" + this.path + "\")");
                }
            },
            onLeave: function (retval) {
                if (this.path && retval.isNull() && this.path.indexOf("/system/") === -1) {
                    logLine("DLOPEN-FAIL", fn + "(\"" + this.path + "\") returned NULL");
                }
            }
        });
    });

    const pcreateAddr = findExport("libc.so", "pthread_create");
    if (pcreateAddr) {
        Interceptor.attach(pcreateAddr, {
            onEnter: function (args) {
                const startFn = args[2];
                const mod = Process.findModuleByAddress(startFn);
                if (mod && mod.path.indexOf("/system/") === -1 &&
                    mod.path.indexOf("/apex/") === -1 &&
                    mod.path.indexOf("/vendor/") === -1 &&
                    mod.name.indexOf("frida") === -1) {
                    logLine("PTHREAD", "start=" + fmtAddr(startFn) + " caller=" + fmtAddr(this.returnAddress));
                }
            }
        });
    }

    const openatAddr = findExport("libc.so", "openat");
    if (openatAddr) {
        Interceptor.attach(openatAddr, {
            onEnter: function (args) {
                if (args[1].isNull()) return;
                const p = args[1].readCString();
                if (!p || !WATCH_PATH_RE.test(p)) return;
                this.watched = p;
                this.caller = fmtAddr(this.returnAddress);
            },
            onLeave: function (retval) {
                if (!this.watched) return;
                logLine("OPENAT", "path=\"" + this.watched + "\" fd=" + retval.toInt32() + " caller=" + this.caller);
            }
        });
    }

    const connectAddr = findExport("libc.so", "connect");
    if (connectAddr) {
        Interceptor.attach(connectAddr, {
            onEnter: function (args) {
                const sa = args[1];
                if (sa.isNull()) return;
                if (sa.readU16() === 2) {
                    const port = (sa.add(2).readU8() << 8) | sa.add(3).readU8();
                    if (port === 27042 || port === 27043 || port === 23946) {
                        logLine("PORT-SCAN", "connect() probed port " + port + " caller=" + fmtAddr(this.returnAddress));
                    }
                }
            }
        });
    }
}

// ============================================================
// 4. JAVA HOOKS (Graceful degradation on Android 16 ART)
// ============================================================
function installJavaHooks() {
    try {
        Java.perform(function () {
            logLine("INIT", "Java runtime attached");

            try {
                const TG = Java.use("java.lang.ThreadGroup");
                TG.uncaughtException.implementation = function (t, e) {
                    const Log = Java.use("android.util.Log");
                    logLine("JAVA-CRASH", "Uncaught in thread \"" + t.getName() + "\":\n" + Log.getStackTraceString(e));
                    return this.uncaughtException(t, e);
                };
            } catch (_) {}

            try {
                const Sys = Java.use("java.lang.System");
                Sys.exit.implementation = function (code) {
                    logLine("JAVA-KILL", "System.exit(" + code + ")\n" + javaBacktrace());
                    if (!BLOCK_KILL) return this.exit(code);
                };
                Sys.loadLibrary.implementation = function (lib) {
                    logLine("JAVA-LOADLIB", "System.loadLibrary(\"" + lib + "\")");
                    return this.loadLibrary(lib);
                };
            } catch (_) {}

            try {
                const Proc = Java.use("android.os.Process");
                Proc.killProcess.implementation = function (pid) {
                    logLine("JAVA-KILL", "Process.killProcess(" + pid + ")\n" + javaBacktrace());
                    if (!BLOCK_KILL) return this.killProcess(pid);
                };
            } catch (_) {}

            try {
                const Act = Java.use("android.app.Activity");
                ["finish", "finishAffinity", "finishAndRemoveTask"].forEach(function (m) {
                    if (!Act[m]) return;
                    Act[m].overloads.forEach(function (ov) {
                        ov.implementation = function () {
                            logLine("JAVA-FINISH", this.$className + "." + m + "()\n" + javaBacktrace());
                            if (!BLOCK_KILL) return ov.apply(this, arguments);
                        };
                    });
                });
            } catch (_) {}

            try {
                const APM = Java.use("android.app.ApplicationPackageManager");
                APM.getPackageInfo.overloads.forEach(function (ov) {
                    ov.implementation = function () {
                        const pkg = String(arguments[0]);
                        const flags = Number(arguments[1]);
                        if ((flags & 0x40) !== 0 || (flags & 0x8000000) !== 0) {
                            logLine("SIG-CHECK", "getPackageInfo(\"" + pkg + "\", flags=0x" + flags.toString(16) + ")\n" + javaBacktrace());
                        }
                        return ov.apply(this, arguments);
                    };
                });
            } catch (_) {}
        });
    } catch (e) {
        logLine("WARN", "Java bridge init failed (native hooks remain active): " + e);
    }
}

function waitForJava(attempts) {
    if (typeof Java !== "undefined" && Java.available) {
        installJavaHooks();
        return;
    }
    if (attempts > 0) {
        setTimeout(function () { waitForJava(attempts - 1); }, 50);
    }
}

// ============================================================
// BOOTSTRAP
// ============================================================
initLogFile();
logLine("START", "pkg=" + PKG + " pid=" + Process.id + " arch=" + Process.arch + " BLOCK_KILL=" + BLOCK_KILL);
logLine("START", "log_file=" + activeLogPath);
installExceptionHandler();
hookNativeKills();
hookNativeProbes();
waitForJava(160);
`

const fridaNativeJniSslTraceJS = `'use strict';

// ============================================================
// CONFIG (Customize TARGET_LIB via Find-and-Replace or leave "" for all app .so)
// ============================================================
const TARGET_LIB = "";
const MSG_RE = /modified|not safe|tamper|invalid|crack|fake|sign|hook|frida|unsafe|integrity|block|expire|license/i;

function isAppModule(mod) {
    if (!mod) return false;
    if (TARGET_LIB !== "") return mod.name === TARGET_LIB;
    if (mod.name.indexOf("frida") !== -1) return false;
    return mod.path.indexOf("/data/app/") !== -1 || mod.path.indexOf("/data/user/") !== -1;
}

function fmtAddr(addr) {
    const m = Process.findModuleByAddress(addr);
    return m ? (m.name + "+0x" + addr.sub(m.base).toString(16)) : String(addr);
}

function bt(ctx) {
    try {
        return Thread.backtrace(ctx, Backtracer.ACCURATE)
            .slice(0, 8)
            .map(function (a) { return "    " + fmtAddr(a); })
            .join("\n");
    } catch (_) { return ""; }
}

// 1. Pure Native ART RegisterNatives + NewStringUTF (No Java.perform required)
function hookArtJni() {
    const art = Process.findModuleByName("libart.so");
    if (!art) {
        console.log("[!] libart.so not found");
        return;
    }

    let regHooked = false;
    let strHooked = false;

    art.enumerateSymbols().forEach(function (sym) {
        if (sym.name.indexOf("CheckJNI") !== -1) return;

        if (!regHooked && sym.name.indexOf("RegisterNatives") !== -1 && sym.name.indexOf("JNI") !== -1) {
            regHooked = true;
            console.log("[+] Hooking " + sym.name);
            Interceptor.attach(sym.address, {
                onEnter: function (args) {
                    const methods = args[2];
                    const count = args[3].toInt32();
                    if (methods.isNull() || count <= 0 || count > 300) return;
                    for (let i = 0; i < count; i++) {
                        const entry = methods.add(i * Process.pointerSize * 3);
                        const name = entry.readPointer().readCString();
                        const sig  = entry.add(Process.pointerSize).readPointer().readCString();
                        const fn   = entry.add(Process.pointerSize * 2).readPointer();
                        const m    = Process.findModuleByAddress(fn);
                        if (isAppModule(m)) {
                            console.log("[JNI-REG] " + name + sig + " -> " + m.name + "+0x" + fn.sub(m.base).toString(16));
                        }
                    }
                }
            });
        }

        if (!strHooked && sym.name.indexOf("NewStringUTF") !== -1 && sym.name.indexOf("JNI") !== -1) {
            strHooked = true;
            console.log("[+] Hooking " + sym.name);
            Interceptor.attach(sym.address, {
                onEnter: function (args) {
                    if (args[1].isNull()) return;
                    let s = "";
                    try { s = args[1].readCString(); } catch (_) { return; }
                    if (s && MSG_RE.test(s)) {
                        console.log("[NEW-STR] \"" + s + "\"\n" + bt(this.context));
                    }
                }
            });
        }
    });
}

// 2. Hook Embedded OpenSSL/BoringSSL SSL_write & SSL_read inside app .so libraries
const hookedMods = new Set();

function hookModuleSsl(mod) {
    if (!isAppModule(mod) || hookedMods.has(mod.name)) return;
    hookedMods.add(mod.name);

    mod.enumerateSymbols().forEach(function (sym) {
        if (sym.name === "SSL_write") {
            console.log("[+] Hooking " + mod.name + "!SSL_write (+0x" + sym.address.sub(mod.base).toString(16) + ")");
            Interceptor.attach(sym.address, {
                onEnter: function (args) {
                    const len = args[2].toInt32();
                    if (len > 0 && len < 16384 && !args[1].isNull()) {
                        try {
                            const txt = args[1].readUtf8String(Math.min(len, 768));
                            if (txt && /HTTP|POST|GET|PUT|\{|sign|size|key|token/i.test(txt)) {
                                console.log("[SSL-OUT][" + mod.name + "] " + txt.replace(/\r?\n/g, " | "));
                            }
                        } catch (_) {}
                    }
                }
            });
        } else if (sym.name === "SSL_read") {
            console.log("[+] Hooking " + mod.name + "!SSL_read (+0x" + sym.address.sub(mod.base).toString(16) + ")");
            Interceptor.attach(sym.address, {
                onEnter: function (args) { this.buf = args[1]; },
                onLeave: function (ret) {
                    const len = ret.toInt32();
                    if (len > 0 && len < 16384 && this.buf && !this.buf.isNull()) {
                        try {
                            const txt = this.buf.readUtf8String(Math.min(len, 768));
                            if (txt && /HTTP|\{|modified|safe|status|error|msg|valid|size/i.test(txt)) {
                                console.log("[SSL-IN][" + mod.name + "] " + txt.replace(/\r?\n/g, " | "));
                            }
                        } catch (_) {}
                    }
                }
            });
        }
    });
}

hookArtJni();
Process.enumerateModules().forEach(hookModuleSsl);

const dlopen = (typeof Module.findGlobalExportByName === "function")
    ? (Module.findGlobalExportByName("android_dlopen_ext") || Module.findGlobalExportByName("dlopen"))
    : null;
if (dlopen) {
    Interceptor.attach(dlopen, {
        onLeave: function (ret) {
            if (!ret.isNull()) {
                Process.enumerateModules().forEach(hookModuleSsl);
            }
        }
    });
}
`

const fridaSslUnpinJS = `'use strict';

function unpinJava() {
    try {
        Java.perform(function () {
            console.log("[UNPIN] Java SSL unpinning starting...");

            try {
                const X509TrustManager = Java.use("javax.net.ssl.X509TrustManager");
                const SSLContext = Java.use("javax.net.ssl.SSLContext");
                const TrustManager = Java.registerClass({
                    name: "com.docdev.TrustAllManager",
                    implements: [X509TrustManager],
                    methods: {
                        checkClientTrusted: function () {},
                        checkServerTrusted: function () {},
                        getAcceptedIssuers: function () { return []; }
                    }
                });
                const tm = [TrustManager.$new()];
                const origInit = SSLContext.init.overload(
                    "[Ljavax.net.ssl.KeyManager;",
                    "[Ljavax.net.ssl.TrustManager;",
                    "java.security.SecureRandom"
                );
                origInit.implementation = function (km, _tm, sr) {
                    return origInit.call(this, km, tm, sr);
                };
                console.log("[UNPIN] + SSLContext.init");
            } catch (_) {}

            try {
                const TMI = Java.use("com.android.org.conscrypt.TrustManagerImpl");
                TMI.verifyChain.implementation = function (untrustedChain) {
                    return untrustedChain;
                };
                console.log("[UNPIN] + Conscrypt TrustManagerImpl.verifyChain");
            } catch (_) {}

            try {
                const Pinner = Java.use("okhttp3.CertificatePinner");
                Pinner.check.overloads.forEach(function (ov) {
                    ov.implementation = function () { return; };
                });
                console.log("[UNPIN] + OkHttp3 CertificatePinner");
            } catch (_) {}

            try {
                const WVC = Java.use("android.webkit.WebViewClient");
                WVC.onReceivedSslError.implementation = function (view, handler, err) {
                    handler.proceed();
                };
                console.log("[UNPIN] + WebViewClient.onReceivedSslError");
            } catch (_) {}
        });
    } catch (e) {
        console.log("[UNPIN] Java unpinning skipped (ART bridge unavailable): " + e);
    }
}

function unpinNative() {
    Process.enumerateModules().forEach(function (mod) {
        if (mod.name.indexOf("ssl") === -1 && mod.path.indexOf("/data/app/") === -1) return;
        try {
            mod.enumerateSymbols().forEach(function (sym) {
                if (sym.name === "X509_verify_cert" || sym.name === "SSL_get_verify_result") {
                    const retVal = (sym.name === "X509_verify_cert") ? 1 : 0;
                    Interceptor.attach(sym.address, {
                        onLeave: function (rv) { rv.replace(ptr(retVal)); }
                    });
                    console.log("[UNPIN] + Native " + mod.name + "!" + sym.name + " -> " + retVal);
                }
            });
        } catch (_) {}
    });
}

setTimeout(function () {
    unpinNative();
    unpinJava();
}, 300);
`

const fridaAntiTamperPatchJS = `'use strict';

// ============================================================
// UNIVERSAL AI-EDITABLE CONFIG (Customize via Find-and-Replace)
// ============================================================
const TARGET_LIB = "libtarget.so";
const NOP_OFFSETS = [];           // ARM64 relative virtual offsets -> NOP
const RET0_OFFSETS = [];          // ARM64 relative virtual offsets -> mov w0, #0; ret
const RET1_OFFSETS = [];          // ARM64 relative virtual offsets -> mov w0, #1; ret
const DUMP_OFFSETS = [];          // Offsets to disassemble around (+/- 0x24 bytes)
const CATCH_BRK_IN_TARGET = true; // Redirect SIGTRAP/brk inside TARGET_LIB -> pthread_exit(0)
const CLOAK_PROC_MAPS = false;    // Hide frida/gadget strings from fopen/fgets on /proc/self/maps
const HTTP_REWRITE_RULES = [];    // [{ url_contains: "/api/check", find_regex: "\"valid\":false", replace_with: "\"valid\":true" }]

function findExport(modName, symName) {
    try {
        if (modName) {
            const m = Process.findModuleByName(modName);
            if (m && typeof m.findExportByName === "function") {
                const a = m.findExportByName(symName);
                if (a) return a;
            }
        }
        if (typeof Module.findGlobalExportByName === "function") {
            return Module.findGlobalExportByName(symName);
        }
    } catch (_) {}
    return null;
}

const pthreadExitAddr = findExport("libc.so", "pthread_exit");
const _openat = new NativeFunction(findExport("libc.so", "openat"), "int", ["int", "pointer", "int", "int"]);
const _lseek  = new NativeFunction(findExport("libc.so", "lseek"),  "int64", ["int", "int64", "int"]);
const _close  = new NativeFunction(findExport("libc.so", "close"),  "int", ["int"]);

function getCurrentBaseApkSize() {
    const ranges = Process.enumerateRanges("r--");
    for (let i = 0; i < ranges.length; i++) {
        const f = ranges[i].file;
        if (f && f.path && f.path.endsWith("/base.apk") && f.path.indexOf("/data/app/") !== -1) {
            const fd = _openat(-100, Memory.allocUtf8String(f.path), 0, 0);
            if (fd >= 0) {
                const sz = _lseek(fd, 0, 2);
                _close(fd);
                console.log("[PATCH] Current base.apk size = " + sz.toString());
                return sz.toString();
            }
        }
    }
    return null;
}

function dumpAround(mod, centerOff) {
    const start = Math.max(0, centerOff - 0x24);
    const end = centerOff + 0x14;
    console.log("--- DISASM " + mod.name + "+0x" + start.toString(16) + "..0x" + end.toString(16) + " ---");
    for (let off = start; off <= end; off += 4) {
        try {
            const ins = Instruction.parse(mod.base.add(off));
            const mark = (off === centerOff) ? "  <===" : "";
            console.log("  +0x" + off.toString(16) + ": " + ins.toString() + mark);
        } catch (_) {}
    }
}

function applyRuntimePatches(mod) {
    console.log("[PATCH] Target loaded: " + mod.name + " base=" + mod.base);

    DUMP_OFFSETS.forEach(function (off) { dumpAround(mod, off); });

    NOP_OFFSETS.forEach(function (off) {
        try {
            Memory.patchCode(mod.base.add(off), 4, function (code) {
                code.writeU32(0xd503201f); // ARM64 NOP
            });
            console.log("[PATCH] NOP -> " + mod.name + "+0x" + off.toString(16));
        } catch (e) {
            console.log("[PATCH] NOP failed at +0x" + off.toString(16) + ": " + e);
        }
    });

    RET0_OFFSETS.forEach(function (off) {
        try {
            Memory.patchCode(mod.base.add(off), 8, function (code) {
                code.writeU32(0x52800000); // mov w0, #0
                code.writeU32(0xd65f03c0); // ret
            });
            console.log("[PATCH] RET0 -> " + mod.name + "+0x" + off.toString(16));
        } catch (e) {
            console.log("[PATCH] RET0 failed at +0x" + off.toString(16) + ": " + e);
        }
    });

    RET1_OFFSETS.forEach(function (off) {
        try {
            Memory.patchCode(mod.base.add(off), 8, function (code) {
                code.writeU32(0x52800020); // mov w0, #1
                code.writeU32(0xd65f03c0); // ret
            });
            console.log("[PATCH] RET1 -> " + mod.name + "+0x" + off.toString(16));
        } catch (e) {
            console.log("[PATCH] RET1 failed at +0x" + off.toString(16) + ": " + e);
        }
    });

    if (CATCH_BRK_IN_TARGET && pthreadExitAddr) {
        Process.setExceptionHandler(function (details) {
            const m = Process.findModuleByAddress(details.address);
            const mname = m ? m.name : "";
            if (details.type === "access-violation" &&
                details.memory && String(details.memory.address) === "0x0" &&
                /\.(oat|odex)$/.test(mname)) {
                return false;
            }
            if (details.type === "breakpoint" && mname === TARGET_LIB) {
                const off = details.address.sub(m.base).toString(16);
                console.log("[PATCH] Caught trap at " + TARGET_LIB + "+0x" + off + " -> pthread_exit(0)");
                details.context.x0 = ptr(0);
                details.context.pc = pthreadExitAddr;
                return true;
            }
            return false;
        });
    }

    if (CLOAK_PROC_MAPS) {
        const strstrAddr = findExport("libc.so", "strstr");
        if (strstrAddr) {
            Interceptor.attach(strstrAddr, {
                onEnter: function (args) {
                    if (args[1].isNull()) return;
                    const needle = args[1].readCString() || "";
                    if (/frida|gadget|gum-js|gmain|linjector|xposed|magisk/i.test(needle)) {
                        this.hide = true;
                    }
                },
                onLeave: function (rv) {
                    if (this.hide) rv.replace(ptr(0));
                }
            });
            console.log("[PATCH] Enabled libc strstr cloaking for instrumentation strings");
        }
    }

    if (HTTP_REWRITE_RULES.length > 0) {
        const realSize = getCurrentBaseApkSize() || "";
        const trackedRules = new Map();
        let writeAddr = null, readAddr = null;
        mod.enumerateSymbols().forEach(function (sym) {
            if (sym.name === "SSL_write") writeAddr = sym.address;
            if (sym.name === "SSL_read")  readAddr  = sym.address;
        });
        if (writeAddr && readAddr) {
            Interceptor.attach(writeAddr, {
                onEnter: function (args) {
                    const len = args[2].toInt32();
                    if (len <= 0 || len > 16384 || args[1].isNull()) return;
                    let txt = "";
                    try { txt = args[1].readUtf8String(len); } catch (_) { return; }
                    for (let i = 0; i < HTTP_REWRITE_RULES.length; i++) {
                        const rule = HTTP_REWRITE_RULES[i];
                        if (rule.url_contains && txt.indexOf(rule.url_contains) !== -1) {
                            trackedRules.set(args[0].toString(), rule);
                            const gzipHdr = "Accept-Encoding: deflate, gzip";
                            const idx = txt.indexOf(gzipHdr);
                            if (idx !== -1) {
                                args[1].add(idx).writeUtf8String("X-Pad-Header: 0000000000000000");
                            }
                            break;
                        }
                    }
                }
            });
            Interceptor.attach(readAddr, {
                onEnter: function (args) {
                    this.sslKey = args[0].toString();
                    this.buf = args[1];
                    this.maxLen = args[2].toInt32();
                },
                onLeave: function (rv) {
                    const len = rv.toInt32();
                    const rule = trackedRules.get(this.sslKey);
                    if (len <= 0 || !rule) return;
                    let txt = "";
                    try { txt = this.buf.readUtf8String(len); } catch (_) { return; }
                    const replVal = String(rule.replace_with || "").replace("__BASE_APK_SIZE__", realSize);
                    const replaced = txt.replace(new RegExp(rule.find_regex), replVal);
                    if (replaced !== txt && replaced.length <= this.maxLen) {
                        this.buf.writeUtf8String(replaced);
                        rv.replace(ptr(replaced.length));
                        console.log("[PATCH] Rewrote HTTP response for " + rule.url_contains);
                    }
                }
            });
        }
    }
}

const existing = Process.findModuleByName(TARGET_LIB);
if (existing) {
    applyRuntimePatches(existing);
} else {
    const dlopen = findExport(null, "android_dlopen_ext") || findExport(null, "dlopen");
    if (dlopen) {
        Interceptor.attach(dlopen, {
            onEnter: function (args) {
                this.p = args[0].isNull() ? "" : args[0].readCString();
            },
            onLeave: function (ret) {
                if (this.p && this.p.indexOf(TARGET_LIB) !== -1 && !ret.isNull()) {
                    const m = Process.findModuleByName(TARGET_LIB);
                    if (m) applyRuntimePatches(m);
                }
            }
        });
    }
}
`

const fridaRuntimeUnpackerJS = `'use strict';

function findExport(modName, symName) {
    try {
        if (modName) {
            const m = Process.findModuleByName(modName);
            if (m && typeof m.findExportByName === "function") {
                const a = m.findExportByName(symName);
                if (a) return a;
            }
        }
        if (typeof Module.findGlobalExportByName === "function") {
            return Module.findGlobalExportByName(symName);
        }
    } catch (_) {}
    return null;
}

const _fopen  = new NativeFunction(findExport("libc.so", "fopen"),  "pointer", ["pointer", "pointer"]);
const _fwrite = new NativeFunction(findExport("libc.so", "fwrite"), "size_t",  ["pointer", "size_t", "size_t", "pointer"]);
const _fread  = new NativeFunction(findExport("libc.so", "fread"),  "size_t",  ["pointer", "size_t", "size_t", "pointer"]);
const _fclose = new NativeFunction(findExport("libc.so", "fclose"), "int",     ["pointer"]);
const _mkdir  = new NativeFunction(findExport("libc.so", "mkdir"),  "int",     ["pointer", "int"]);

function readPkg() {
    const fp = _fopen(Memory.allocUtf8String("/proc/self/cmdline"), Memory.allocUtf8String("rb"));
    if (fp.isNull()) return "unknown";
    const buf = Memory.alloc(256);
    const n = _fread(buf, 1, 255, fp);
    _fclose(fp);
    buf.add(Math.min(255, Number(n))).writeU8(0);
    return (buf.readCString() || "unknown").split(":")[0];
}

const PKG = readPkg();
const DUMP_DIR = "/data/user/0/" + PKG + "/files/docdev_dumps";
try { _mkdir(Memory.allocUtf8String(DUMP_DIR), 0o777); } catch (_) {}

let dumpSeq = 0;

function writeDump(name, bufPtr, size) {
    dumpSeq++;
    const safe = String(name || ("chunk_" + dumpSeq)).replace(/[^a-zA-Z0-9._-]/g, "_");
    const outPath = DUMP_DIR + "/" + dumpSeq + "_" + safe;
    const fp = _fopen(Memory.allocUtf8String(outPath), Memory.allocUtf8String("wb"));
    if (!fp.isNull()) {
        _fwrite(bufPtr, 1, size, fp);
        _fclose(fp);
        console.log("[DUMP] Saved " + size + " bytes -> " + outPath);
    } else {
        console.log("[DUMP] Failed to open " + outPath);
    }
}

function hookLua(mod) {
    ["luaL_loadbufferx", "luaL_loadbuffer"].forEach(function (symName) {
        const addr = findExport(mod.name, symName);
        if (!addr) return;
        console.log("[DUMP] Hooking " + mod.name + "!" + symName);
        Interceptor.attach(addr, {
            onEnter: function (args) {
                const buf = args[1];
                const sz = args[2].toInt32();
                const name = args[3].isNull() ? ("lua_" + dumpSeq + ".lua") : args[3].readCString();
                if (!buf.isNull() && sz > 0 && sz < 16 * 1024 * 1024) {
                    writeDump(name, buf, sz);
                }
            }
        });
    });
}

// 1. Scan loaded scripting engines (Lua/custom VMs) dynamically
Process.enumerateModules().forEach(function (m) {
    if (m.name.toLowerCase().indexOf("lua") !== -1) {
        hookLua(m);
    }
});

// 2. Native ART DexFile open hooks (works even when Java bridge is unavailable)
const artMod = Process.findModuleByName("libart.so") || Process.findModuleByName("libdexfile.so");
if (artMod) {
    artMod.enumerateSymbols().forEach(function (sym) {
        if (sym.name.indexOf("OpenMemory") !== -1 && sym.name.indexOf("DexFile") !== -1) {
            try {
                Interceptor.attach(sym.address, {
                    onEnter: function (args) {
                        const base = args[1];
                        const sz = args[2].toInt32();
                        if (!base.isNull() && sz > 112 && sz < 32 * 1024 * 1024) {
                            const magic = base.readCString(4);
                            if (magic === "dex\n") {
                                writeDump("art_mem_" + sz + ".dex", base, sz);
                            }
                        }
                    }
                });
                console.log("[DUMP] Hooked native " + sym.name);
            } catch (_) {}
        }
    });
}

// 3. Java InMemoryDexClassLoader ByteBuffer extractor
try {
    Java.perform(function () {
        const InMem = Java.use("dalvik.system.InMemoryDexClassLoader");
        InMem.$init.overloads.forEach(function (ov) {
            ov.implementation = function () {
                console.log("[DUMP] InMemoryDexClassLoader invoked (" + arguments.length + " args)");
                try {
                    const first = arguments[0];
                    if (first && typeof first.remaining === "function") {
                        const dup = first.duplicate();
                        const sz = dup.remaining();
                        const arr = Java.array("byte", new Array(sz).fill(0));
                        dup.get(arr);
                        const tmp = Memory.alloc(sz);
                        tmp.writeByteArray(arr);
                        writeDump("inmem_" + sz + ".dex", tmp, sz);
                    }
                } catch (e) {
                    console.log("[DUMP] ByteBuffer dump skipped: " + e);
                }
                return ov.apply(this, arguments);
            };
        });
    });
} catch (_) {}
`

const pyElfAnalyzer = `#!/usr/bin/env python3
"""
Zero-dependency ELF64/32 virtual-to-file offset mapper, symbol/string inspector,
and verified atomic binary patcher.
"""
import argparse, json, os, re, shutil, struct, subprocess, sys

NOISE_SYM_RE = re.compile(
    r"^(SSL_|TLS|X509|EVP_|CRYPTO_|ASN1_|BIO_|BN_|EC_|RSA_|SHA|MD5|HMAC|"
    r"PEM_|PKCS|Curl_|curl_|OBJ_|ERR_|RAND_|OCSP_|CMS_|TS_|UI_|CONF_|ENGINE_|"
    r"i2d_|d2i_|sk_|lh_|ossl_)"
)

def parse_elf_loads(data):
    if data[:4] != b"\x7fELF":
        raise ValueError("not an ELF binary")
    elf_class = data[4]
    if elf_class == 2:  # ELF64
        e_phoff, = struct.unpack_from("<Q", data, 32)
        e_phentsize, e_phnum = struct.unpack_from("<HH", data, 54)
        loads = []
        for i in range(e_phnum):
            p_type, p_flags, p_off, p_vaddr, _, p_filesz, p_memsz, _ = struct.unpack_from(
                "<IIQQQQQQ", data, e_phoff + i * e_phentsize
            )
            if p_type == 1:
                loads.append((p_off, p_vaddr, p_filesz, p_memsz, p_flags))
        return 64, loads
    elif elf_class == 1:  # ELF32
        e_phoff, = struct.unpack_from("<I", data, 28)
        e_phentsize, e_phnum = struct.unpack_from("<HH", data, 42)
        loads = []
        for i in range(e_phnum):
            p_type, p_off, p_vaddr, _, p_filesz, p_memsz, p_flags, _ = struct.unpack_from(
                "<IIIIIIII", data, e_phoff + i * e_phentsize
            )
            if p_type == 1:
                loads.append((p_off, p_vaddr, p_filesz, p_memsz, p_flags))
        return 32, loads
    raise ValueError(f"unsupported ELF class: {elf_class}")

def vaddr_to_foff(loads, rel_vaddr):
    base_vaddr = min(v & ~0xfff for _, v, _, _, _ in loads)
    target_va = base_vaddr + rel_vaddr
    for p_off, p_vaddr, p_filesz, _, _ in loads:
        if p_vaddr <= target_va < p_vaddr + p_filesz:
            return p_off + (target_va - p_vaddr)
    raise ValueError(f"virtual offset 0x{rel_vaddr:x} is not mapped in any PT_LOAD segment")

def cmd_summary(path):
    data = open(path, "rb").read()
    bits, loads = parse_elf_loads(data)
    res = {
        "file": os.path.basename(path),
        "size": len(data),
        "bits": bits,
        "pt_load_count": len(loads),
        "needed": [],
        "filtered_exports": [],
        "interesting_strings": [],
    }
    try:
        out = subprocess.check_output(["readelf", "-d", path], text=True, stderr=subprocess.DEVNULL)
        res["needed"] = re.findall(r"Shared library: \[([^\]]+)\]", out)
    except Exception:
        pass
    try:
        out = subprocess.check_output(["nm", "-D", "--defined-only", path], text=True, stderr=subprocess.DEVNULL)
        for ln in out.splitlines():
            parts = ln.split()
            if len(parts) >= 3 and not NOISE_SYM_RE.match(parts[2]):
                res["filtered_exports"].append(f"0x{parts[0]} {parts[2]}")
                if len(res["filtered_exports"]) >= 80:
                    break
    except Exception:
        pass
    raw_strings = re.findall(rb"[ -~]{5,120}", data)
    pat = re.compile(r"(http|https|/api/|base\.apk|META-INF|/proc/|frida|magisk|xposed|root|tamper|integrity|verify|signature|license|decrypt|JNI_OnLoad|il2cpp|flutter|ptrace|dlopen)", re.I)
    seen = set()
    for s in raw_strings:
        txt = s.decode("ascii", errors="ignore")
        if pat.search(txt) and txt not in seen:
            seen.add(txt)
            res["interesting_strings"].append(txt)
            if len(res["interesting_strings"]) >= 60:
                break
    print(json.dumps(res, indent=2))

def cmd_read(path, vaddr_hex, length):
    data = open(path, "rb").read()
    _, loads = parse_elf_loads(data)
    rel = int(vaddr_hex, 16)
    foff = vaddr_to_foff(loads, rel)
    chunk = data[foff:foff + length]
    print(json.dumps({
        "vaddr": hex(rel),
        "file_offset": hex(foff),
        "hex": chunk.hex(),
        "length": len(chunk),
    }, indent=2))

def cmd_patch(path, patches_json):
    patches = json.loads(patches_json)
    data = bytearray(open(path, "rb").read())
    _, loads = parse_elf_loads(data)
    bak = path + ".bak"
    if not os.path.exists(bak):
        shutil.copy2(path, bak)
    applied = []
    for p in patches:
        rel = int(p["vaddr_hex"], 16)
        exp = bytes.fromhex(p["expected_hex"].replace(" ", "")) if p.get("expected_hex") else None
        rep = bytes.fromhex(p["replacement_hex"].replace(" ", ""))
        foff = vaddr_to_foff(loads, rel)
        cur = bytes(data[foff:foff + len(rep)])
        if exp is not None and cur != exp:
            raise SystemExit(json.dumps({
                "ok": False,
                "error": f"byte mismatch at +0x{rel:x} (file 0x{foff:x}): got {cur.hex()}, expected {exp.hex()}"
            }))
        data[foff:foff + len(rep)] = rep
        applied.append({
            "vaddr": hex(rel),
            "file_offset": hex(foff),
            "old_hex": cur.hex(),
            "new_hex": rep.hex(),
            "description": p.get("description", ""),
        })
    open(path, "wb").write(data)
    print(json.dumps({"ok": True, "backup": bak, "applied": applied}, indent=2))

def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("mode", choices=["summary", "read", "patch"])
    ap.add_argument("so_path")
    ap.add_argument("--vaddr", default="0x0")
    ap.add_argument("--length", type=int, default=32)
    ap.add_argument("--patches", default="[]")
    args = ap.parse_args()
    if args.mode == "summary":
        cmd_summary(args.so_path)
    elif args.mode == "read":
        cmd_read(args.so_path, args.vaddr, args.length)
    elif args.mode == "patch":
        cmd_patch(args.so_path, args.patches)

if __name__ == "__main__":
    main()
`

const pyResourceSanitizer = `#!/usr/bin/env python3
"""
Sanitizes malformed res/values*/*.xml non-reference resource entries so apktool b
with aapt2 succeeds across obfuscated or legacy APKs.
"""
import json, re, sys
from pathlib import Path

REF_TYPES = ("xml", "layout", "menu", "raw", "anim", "animator")
TYPE_ATTR_RE = re.compile(r'\btype="(' + "|".join(REF_TYPES) + r')"')
TAG_RE = re.compile(
    r'(?P<open><(?P<tag>xml|layout|menu|raw|anim|animator|item)(?P<attrs>[^>]*)>)'
    r'(?P<val>[^<]*)(?P<close></(?P=tag)>)'
)
SELF_CLOSING_RE = re.compile(
    r'<(?P<tag>xml|layout|menu|raw|anim|animator|item)(?P<attrs>[^>]*?)\s*/>'
)

def sanitize_workdir(workdir):
    res_dir = Path(workdir) / "res"
    if not res_dir.exists():
        return {"ok": True, "fixed_count": 0, "files": []}
    fixed_count = 0
    touched = []
    for vf in sorted(res_dir.glob("values*/*.xml")):
        if vf.name == "public.xml":
            continue
        txt = vf.read_text(errors="ignore")
        orig = txt

        def fix_tag(m):
            nonlocal fixed_count
            tag, attrs, val = m.group("tag"), m.group("attrs"), m.group("val").strip()
            if tag == "item" and not TYPE_ATTR_RE.search(attrs):
                return m.group(0)
            if val.startswith("@") or val.startswith("?"):
                return m.group(0)
            fixed_count += 1
            return f"{m.group('open')}@null{m.group('close')}"

        def fix_self(m):
            nonlocal fixed_count
            tag, attrs = m.group("tag"), m.group("attrs")
            if tag == "item" and not TYPE_ATTR_RE.search(attrs):
                return m.group(0)
            fixed_count += 1
            return f"<{tag}{attrs}>@null</{tag}>"

        txt = TAG_RE.sub(fix_tag, txt)
        txt = SELF_CLOSING_RE.sub(fix_self, txt)
        if txt != orig:
            vf.write_text(txt)
            touched.append(str(vf.relative_to(workdir)))

    return {"ok": True, "fixed_count": fixed_count, "files": touched}

if __name__ == "__main__":
    if len(sys.argv) < 2:
        raise SystemExit("usage: py_resource_sanitizer.py <apk_workdir>")
    print(json.dumps(sanitize_workdir(sys.argv[1]), indent=2))
`

const pySmaliTriage = `#!/usr/bin/env python3
"""
Static smali triage scanner for harmful behaviors and anti-tamper protections.
Automatically skips framework packages (androidx, kotlin, google, apache).
"""
import json, os, re, sys
from pathlib import Path

LIB_PREFIXES = (
    "/androidx/", "/android/support/", "/kotlin/", "/kotlinx/",
    "/com/google/android/", "/org/jetbrains/", "/org/apache/"
)

PATTERNS = {
    "security_root_check": re.compile(r'const-string(?:/\w+)?\s+[vp]\d+,\s*"(?:su|/system/bin/su|/system/xbin/su|magisk|busybox|superuser|test-keys)"'),
    "security_emulator_check": re.compile(r'const-string(?:/\w+)?\s+[vp]\d+,\s*"(?:goldfish|ranchu|qemu|vbox86|genymotion|sdk_gphone)"'),
    "security_frida_check": re.compile(r'const-string(?:/\w+)?\s+[vp]\d+,\s*"[^"]*(?:frida|gum-js-loop|27042|LIBFRIDA)[^"]*"', re.I),
    "security_signature_check": re.compile(r"(GET_SIGNATURES|GET_SIGNING_CERTIFICATES|->signatures:|->signingInfo:|getApkContentsSigners)"),
    "security_anti_debug": re.compile(r"(isDebuggerConnected|waitingForDebugger)"),
    "security_ssl_pinning": re.compile(r"(CertificatePinner|X509TrustManager|HostnameVerifier|TrustManagerImpl)"),
    "packer_dynamic_dex": re.compile(r"(DexClassLoader|InMemoryDexClassLoader|PathClassLoader|StubApplication)"),
    "native_load": re.compile(r"System;->(loadLibrary|load)\("),
    "crypto_cipher": re.compile(r"Ljavax/crypto/Cipher;->getInstance\("),
    "webview_js_bridge": re.compile(r"WebView;->addJavascriptInterface\("),
    "behavior_screen_lock": re.compile(r"->startLockTask\("),
    "behavior_audio_control": re.compile(r"AudioManager;->setStreamVolume\("),
    "behavior_device_admin": re.compile(r"DevicePolicyManager;->(lockNow|wipeData|resetPassword)"),
    "behavior_accessibility": re.compile(r"AccessibilityService;->performGlobalAction\("),
    "behavior_overlay_window": re.compile(r"SYSTEM_ALERT_WINDOW|TYPE_APPLICATION_OVERLAY"),
    "behavior_sms_telephony": re.compile(r"SmsManager;->sendTextMessage\(|TelephonyManager;->getDeviceId\("),
}

def iter_app_smali(workdir):
    base = Path(workdir)
    for sub in sorted(base.iterdir()):
        if sub.is_dir() and (sub.name == "smali" or sub.name.startswith("smali_")):
            for root, _, files in os.walk(sub):
                norm = root.replace("\\", "/") + "/"
                if any(p in norm for p in LIB_PREFIXES):
                    continue
                for f in files:
                    if f.endswith(".smali"):
                        yield os.path.join(root, f)

def scan(workdir):
    hits = {k: [] for k in PATTERNS}
    scanned = 0
    for fp in iter_app_smali(workdir):
        scanned += 1
        rel = os.path.relpath(fp, workdir)
        try:
            src = open(fp, "r", errors="ignore").read()
        except Exception:
            continue
        for name, rx in PATTERNS.items():
            if len(hits[name]) < 25 and rx.search(src):
                hits[name].append(rel)
    return {"ok": True, "smali_files_scanned": scanned, "findings": {k: v for k, v in hits.items() if v}}

if __name__ == "__main__":
    if len(sys.argv) < 2:
        raise SystemExit("usage: py_smali_triage.py <apk_workdir>")
    print(json.dumps(scan(sys.argv[1]), indent=2))
`