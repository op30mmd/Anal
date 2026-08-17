/*
 * ============================================================================
 *  earfcn_lock.frida.js — hook Samsung secril (libsec-ril.so) PCI/EARFCN lock
 *  Target: Frida 17.17.0  (works on 16.x too)
 *  Arch:   AArch64 / arm64-v8a
 *  Binary: libsec-ril.so  (build id 701ac2ab36682de67fc62798e3729888, API 33)
 * ============================================================================
 *
 *  WHAT THIS HOOKS
 *  ---------------
 *  Samsung's vendor RIL implements an engineering "PCI / EARFCN lock" feature
 *  (LTE cell + frequency lock, a.k.a. hidden-menu lock) with this call chain:
 *
 *    Android / OEM hook (RIL_REQUEST_OEM_HOOK_RAW)
 *      └─ HiddenManager::DoRequestOemHiddenMenu(Request*)          @ 0x3515cc
 *           ├─ HiddenManager::DoOemSetPciEarfcnLock(req, raw)     @ 0x34e4a8
 *           └─ HiddenManager::DoOemGetPciEarfcnLock(req, raw)     @ 0x34e3dc
 *                │
 *                ▼  ModemProxy::SetPciEarfcnLock(msg, data)       @ 0x2c63a4
 *                ▼  IpcModem::SetPciEarfcnLock(msg, data)         @ 0x443c8c
 *                ▼  IpcModemImplHidden::SetPciEarfcnLock(msg,data)@ 0x4577d8
 *                │    (calls channel vtable +0x370)
 *                ▼
 *      IpcProtocol41Net ::IpcTxNetSetPciEarfcnLockIpc(char *data) @ 0x490c20   <-- THE ONE
 *      IpcProtocol41Misc::IpcTxHiddenSetPciEarfcnLock(char *data) @ 0x480670   (alt channel, cmd 0x1f22)
 *                │
 *                ▼  modem IPC frame, command 0x3308 = "NET_PCI_EARFCN_LOCK_ENABLE"
 *
 *  THE PAYLOAD (7 bytes, the `char *data` argument)
 *  ------------------------------------------------
 *    offset  size   meaning
 *    ------  ----   -------------------------------------------
 *    +0      1      enable flag  (0 = disable lock, 1 = enable)
 *    +1      2      PCI          (Physical Cell Id, little-endian u16)
 *    +3      4      EARFCN       (E-UTRA Absolute RF Channel Number, LE u32)
 *
 *  These 7 bytes are re-serialized into a 14-byte IPC frame sent to the modem:
 *    00 0e | 00 00 | 08 33 | 03 | <enable> | <PCI BE16> | <EARFCN BE32>
 *           ^len     ^cmd=0x3308 ^sub      ^payload[0]  ^payload[1..2] ^payload[3..6]
 *
 *  GET response (from IpcRxNetGetPciEarfcnLockIpc / IpcRxHiddenGetPciEarfcnLock):
 *    data[6] == 2  → 7-byte lock payload follows at data+7.
 *
 *  HOW TO RUN
 *  ----------
 *    The library is loaded by the RIL daemon (rild) which runs as user `radio`,
 *    so you need a rooted device.
 *
 *    # attach to the already-running daemon (also try: vendor-rild, ril-daemon)
 *    frida -U -n rild -l earfcn_lock.frida.js
 *
 *    # or spawn it
 *    frida -U -f /vendor/bin/hw/rild -l earfcn_lock.frida.js
 *
 *    # then, from the REPL, to actively force a lock (needs one captured `this`):
 *    setEarfcnLock(1, 12, 6400)      // enable lock, PCI=12, EARFCN=6400
 *    setEarfcnLock(0, 0, 0)          // disable lock
 *    getEarfcnLock()                 // ask the modem for the current lock
 *    status()                        // print captured state
 * ============================================================================
 */

'use strict';

/* ----------------------------------------------------------------------------
 *  CONFIG
 * ------------------------------------------------------------------------- */
const CONFIG = {
    // Set to true to silently *rewrite* the lock values before they hit the modem.
    override: false,

    // When override is true:  null = leave that field untouched,
    // otherwise the value written. (EARFCN locking itself is what most people
    // want to force — e.g. forceEarfcn: 6400 pins the LTE channel.)
    forceEnable: null,     // 0 or 1
    forcePci:    null,     // 0..503
    forceEarfcn: null,     // e.g. 6300 / 6400 / 6500 …

    // Log raw 7-byte payload hexdump alongside the parsed values.
    logPayloadHex: true,

    // How long (ms) to wait for libsec-ril.so to appear in the process.
    moduleWaitMs: 15000,
};

/* ----------------------------------------------------------------------------
 *  Symbol table: exported mangled names + PIE offsets (verified against build id
 *  701ac2ab36682de67fc62798e3729888). Resolve by name first, offset as fallback.
 * ------------------------------------------------------------------------- */
const TARGETS = {
    // ---- SET (the important ones) ----
    txNetSet: {
        name: '_ZN16IpcProtocol41Net27IpcTxNetSetPciEarfcnLockIpcEPc',  // (this, char* data)
        off:  0x490c20,
        label: 'IpcProtocol41Net::IpcTxNetSetPciEarfcnLockIpc',
    },
    txMiscSet: {
        name: '_ZN17IpcProtocol41Misc27IpcTxHiddenSetPciEarfcnLockEPc', // (this, char* data)
        off:  0x480670,
        label: 'IpcProtocol41Misc::IpcTxHiddenSetPciEarfcnLock',
    },
    oemSet: {
        name: '_ZN13HiddenManager21DoOemSetPciEarfcnLockEP7RequestP10ReqDataRaw',
        off:  0x34e4a8,
        label: 'HiddenManager::DoOemSetPciEarfcnLock',
    },
    // ---- GET ----
    txNetGet: {
        name: '_ZN16IpcProtocol41Net27IpcTxNetGetPciEarfcnLockIpcEv',    // (this)
        off:  0x490bac,
        label: 'IpcProtocol41Net::IpcTxNetGetPciEarfcnLockIpc',
    },
    txMiscGet: {
        name: '_ZN17IpcProtocol41Misc27IpcTxHiddenGetPciEarfcnLockEv',   // (this)
        off:  0x4805fc,
        label: 'IpcProtocol41Misc::IpcTxHiddenGetPciEarfcnLock',
    },
    oemGet: {
        name: '_ZN13HiddenManager21DoOemGetPciEarfcnLockEP7RequestP10ReqDataRaw',
        off:  0x34e3dc,
        label: 'HiddenManager::DoOemGetPciEarfcnLock',
    },
    // ---- RX (GET responses) ----
    rxNetGet: {
        name: '_ZN16IpcProtocol41Net27IpcRxNetGetPciEarfcnLockIpcEPciRiR14RegistrantType',
        off:  0x498a68,
        label: 'IpcProtocol41Net::IpcRxNetGetPciEarfcnLockIpc',
    },
    rxMiscGet: {
        name: '_ZN17IpcProtocol41Misc27IpcRxHiddenGetPciEarfcnLockEPciRiR14RegistrantType',
        off:  0x484918,
        label: 'IpcProtocol41Misc::IpcRxHiddenGetPciEarfcnLock',
    },
    // ---- intermediate layers (informational) ----
    modemImplHiddenSet: {
        name: '_ZN18IpcModemImplHidden16SetPciEarfcnLockEP7MessagePc',
        off:  0x4577d8,
        label: 'IpcModemImplHidden::SetPciEarfcnLock',
    },
    ipcModemSet: {
        name: '_ZN8IpcModem16SetPciEarfcnLockEP7MessagePc',
        off:  0x443c8c,
        label: 'IpcModem::SetPciEarfcnLock',
    },
    modemProxySet: {
        name: '_ZN10ModemProxy16SetPciEarfcnLockEP7MessagePc',
        off:  0x2c63a4,
        label: 'ModemProxy::SetPciEarfcnLock',
    },
};

/* ----------------------------------------------------------------------------
 *  State
 * ------------------------------------------------------------------------- */
const state = {
    module: null,
    base: null,
    resolved: {},     // key -> NativePointer (runtime address)
    capturedNetThis: null,    // IpcProtocol41Net instance (x0 of txNetSet)
    capturedMiscThis: null,   // IpcProtocol41Misc instance
    hooks: {},
    lockCount: 0,
};

/* ----------------------------------------------------------------------------
 *  Helpers
 * ------------------------------------------------------------------------- */
const LOG = (msg) => console.log('[earfcn] ' + msg);

function waitForModule(name, timeoutMs) {
    const deadline = Date.now() + timeoutMs;
    while (Date.now() < deadline) {
        const m = Process.findModuleByName(name);
        if (m) return m;
        Thread.sleep(50);
    }
    return null;
}

function resolve(target) {
    // 1) by exported symbol name (works: these are GLOBAL/DEFAULT in .dynsym)
    const byName = Module.findExportByName(state.module.name, target.name);
    if (byName && !byName.isNull()) return byName;
    // 2) by PIE offset
    if (state.base) return state.base.add(target.off);
    return null;
}

function hexdump(ptr, n) {
    const bytes = [];
    for (let i = 0; i < n; i++) bytes.push(('0' + ptr.add(i).readU8().toString(16)).slice(-2));
    return bytes.join(' ');
}

function parseLockPayload(p) {
    return {
        enable: p.readU8(),                // +0
        pci:    p.add(1).readU16(),        // +1 (LE)
        earfcn: p.add(3).readU32(),        // +3 (LE)
    };
}

function fmtLock(l) {
    // NOTE: EARFCN → MHz depends on the LTE band, so no generic frequency guess here.
    return `enable=${l.enable} pci=${l.pci} earfcn=${l.earfcn}`;
}

function applyOverride(p) {
    if (!CONFIG.override) return;
    if (CONFIG.forceEnable !== null) p.writeU8(CONFIG.forceEnable & 0xff);
    if (CONFIG.forcePci    !== null) p.add(1).writeU16(CONFIG.forcePci & 0xffff);
    if (CONFIG.forceEarfcn !== null) p.add(3).writeU32(CONFIG.forceEarfcn >>> 0);
}

/* ----------------------------------------------------------------------------
 *  Hook installers
 * ------------------------------------------------------------------------- */
function installHooks() {
    const att = (key, onEnter) => {
        const addr = state.resolved[key];
        if (!addr) { LOG(`skip ${key}: unresolved`); return; }
        try {
            state.hooks[key] = Interceptor.attach(addr, { onEnter });
            LOG(`hooked ${TARGETS[key].label} @ ${addr}`);
        } catch (e) {
            LOG(`FAILED to hook ${TARGETS[key].label}: ${e}`);
        }
    };

    // ---- SET: the actual lock command sent to the modem ----
    att('txNetSet', function (args) {
        const self = args[0];
        const data = args[1];
        state.capturedNetThis = self;
        state.lockCount++;
        const l = parseLockPayload(data);
        LOG(`▶ SET[net]    ${fmtLock(l)}` + (CONFIG.logPayloadHex ? `   [${hexdump(data, 7)}]` : ''));
        applyOverride(data);
        if (CONFIG.override) {
            const l2 = parseLockPayload(data);
            LOG(`   (overridden → ${fmtLock(l2)})`);
        }
    });

    att('txMiscSet', function (args) {
        const self = args[0];
        const data = args[1];
        state.capturedMiscThis = self;
        state.lockCount++;
        const l = parseLockPayload(data);
        LOG(`▶ SET[misc]   ${fmtLock(l)}` + (CONFIG.logPayloadHex ? `   [${hexdump(data, 7)}]` : ''));
        applyOverride(data);
        if (CONFIG.override) {
            const l2 = parseLockPayload(data);
            LOG(`   (overridden → ${fmtLock(l2)})`);
        }
    });

    // ---- OEM entry point (where the framework request lands) ----
    att('oemSet', function (args) {
        const raw = args[2];                    // ReqDataRaw*
        if (raw && !raw.isNull()) {
            const dataPtr = raw.add(0x10).readPointer();  // ReqDataRaw->data
            const len     = raw.add(0x18).readU32();      // ReqDataRaw->len
            if (!dataPtr.isNull() && len >= 7) {
                const l = parseLockPayload(dataPtr);
                LOG(`▶ OEM SET req (len=${len}) ${fmtLock(l)}` +
                    (CONFIG.logPayloadHex ? `   [${hexdump(dataPtr, 7)}]` : ''));
                applyOverride(dataPtr);
            } else {
                LOG(`▶ OEM SET req — empty/short payload (len=${len})`);
            }
        } else {
            LOG(`▶ OEM SET req — no ReqDataRaw`);
        }
    });

    // ---- intermediate layers ----
    att('modemImplHiddenSet', function (args) {
        const data = args[2];                   // char* lock payload
        if (data && !data.isNull()) {
            const l = parseLockPayload(data);
            LOG(`  · IpcModemImplHidden::SetPciEarfcnLock ${fmtLock(l)}`);
        }
    });
    att('ipcModemSet', function (args) {
        const data = args[2];
        if (data && !data.isNull()) {
            const l = parseLockPayload(data);
            LOG(`  · IpcModem::SetPciEarfcnLock ${fmtLock(l)}`);
        }
    });

    // ---- GET: query commands ----
    att('txNetGet', function (args) {
        state.capturedNetThis = args[0];
        LOG('▶ GET[net]    → modem queried for PCI/EARFCN lock');
    });
    att('txMiscGet', function (args) {
        state.capturedMiscThis = args[0];
        LOG('▶ GET[misc]   → modem queried for PCI/EARFCN lock');
    });
    att('oemGet', function () {
        LOG('▶ OEM GET req → PCI/EARFCN lock query');
    });

    // ---- RX: responses ----
    const rxEnter = (name) => function (args) {
        const data = args[1];
        if (data && !data.isNull()) {
            if (data.add(6).readU8() === 2) {   // type == response
                const l = parseLockPayload(data.add(7));
                LOG(`◀ RESP[${name}] ${fmtLock(l)}` +
                    (CONFIG.logPayloadHex ? `   [${hexdump(data.add(7), 7)}]` : ''));
            } else {
                LOG(`◀ RESP[${name}] header type=${data.add(6).readU8()} (not a lock response)`);
            }
        }
    };
    att('rxNetGet', rxEnter('net'));
    att('rxMiscGet', rxEnter('misc'));
}

/* ----------------------------------------------------------------------------
 *  Active helpers exposed over rpc (call from the REPL / Python)
 * ------------------------------------------------------------------------- */
function getThis() {
    return state.capturedNetThis || state.capturedMiscThis;
}

rpc.exports = {
    status() {
        return {
            module: state.module ? state.module.name : null,
            base: state.base ? state.base.toString() : null,
            netThisCaptured: state.capturedNetThis ? state.capturedNetThis.toString() : null,
            miscThisCaptured: state.capturedMiscThis ? state.capturedMiscThis.toString() : null,
            lockEvents: state.lockCount,
            override: CONFIG.override,
            force: { enable: CONFIG.forceEnable, pci: CONFIG.forcePci, earfcn: CONFIG.forceEarfcn },
        };
    },

    // Actively force (or release) the PCI/EARFCN lock by re-invoking the
    // modem-facing SET function with a freshly built 7-byte payload.
    // Requires at least one SET/GET to have been captured (see status()).
    setEarfcnLock(enable, pci, earfcn) {
        const self = getThis();
        if (!self || self.isNull()) {
            throw new Error('No IpcProtocol instance captured yet — trigger a lock or call getEarfcnLock() first.');
        }
        enable = enable ? 1 : 0;
        pci = (pci >>> 0) & 0xffff;
        earfcn = earfcn >>> 0;

        const buf = Memory.alloc(7);
        buf.writeU8(enable);
        buf.add(1).writeU16(pci);
        buf.add(3).writeU32(earfcn);

        const fnAddr = state.resolved.txNetSet;
        if (!fnAddr) throw new Error('IpcTxNetSetPciEarfcnLockIpc not resolved.');
        const fn = new NativeFunction(fnAddr, 'void', ['pointer', 'pointer']);
        fn(self, buf);
        LOG(`⇒ active setEarfcnLock(enable=${enable}, pci=${pci}, earfcn=${earfcn})`);
        return { enable, pci, earfcn };
    },

    // Actively query the modem for the current lock state.
    getEarfcnLock() {
        const self = getThis();
        if (!self || self.isNull()) {
            throw new Error('No IpcProtocol instance captured yet.');
        }
        const fn = new NativeFunction(state.resolved.txNetGet, 'void', ['pointer']);
        fn(self);
        LOG('⇒ active getEarfcnLock() sent');
        return true;
    },

    // Toggle the silent rewrite feature.
    setOverride(enable, forceEnable, forcePci, forceEarfcn) {
        CONFIG.override = !!enable;
        if (forceEnable !== undefined) CONFIG.forceEnable = forceEnable;
        if (forcePci    !== undefined) CONFIG.forcePci    = forcePci;
        if (forceEarfcn !== undefined) CONFIG.forceEarfcn = forceEarfcn;
        LOG(`override=${CONFIG.override} forceEnable=${CONFIG.forceEnable} forcePci=${CONFIG.forcePci} forceEarfcn=${CONFIG.forceEarfcn}`);
        return this.status();
    },
};

/* ----------------------------------------------------------------------------
 *  Boot
 * ------------------------------------------------------------------------- */
state.module = Process.findModuleByName('libsec-ril.so');
if (!state.module) {
    LOG('libsec-ril.so not loaded yet — waiting (attach to rild, or the daemon has not loaded it)…');
    state.module = waitForModule('libsec-ril.so', CONFIG.moduleWaitMs);
}
if (!state.module) {
    LOG('ERROR: libsec-ril.so not found. Are you attached to the RIL daemon (rild)?');
} else {
    state.base = state.module.base;
    LOG(`libsec-ril.so @ ${state.base} (size ${state.module.size})`);
    for (const key of Object.keys(TARGETS)) {
        state.resolved[key] = resolve(TARGETS[key]);
    }
    installHooks();
    LOG('ready.  rpc: setEarfcnLock(1,pci,earfcn) · getEarfcnLock() · setOverride(...) · status()');
}
