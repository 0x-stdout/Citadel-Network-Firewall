// Citadel - Copyright (C) 2026 Mukhtar
// Licensed under the GNU General Public License, version 3 only. See LICENSE.
//! Installs and removes Citadel's filters in the Windows Filtering Platform,
//! and listens for blocked packets.

use std::collections::HashMap;
use std::ffi::c_void;
use std::net::{Ipv4Addr, Ipv6Addr};
use std::ptr::{null, null_mut};
use std::sync::atomic::{AtomicBool, AtomicU32, AtomicU64, Ordering};
use std::sync::Mutex;

use windows_sys::core::GUID;
use windows_sys::Win32::Foundation::HANDLE;
use windows_sys::Win32::NetworkManagement::WindowsFilteringPlatform::*;

use crate::model::{Addr, Profile};
use crate::plan::{self, Cond, FilterSpec, Layer, Who};
use crate::sys::{self, wide};

pub const PROVIDER_KEY: GUID = GUID::from_u128(0x6b2f4e1a_93c7_4d58_a1e2_b7d40c9f3a51);
pub const SUBLAYER_KEY: GUID = GUID::from_u128(0x6b2f4e1a_93c7_4d58_a1e2_b7d40c9f3a52);
const RPC_C_AUTHN_WINNT: u32 = 10;
const FWP_E_ALREADY_EXISTS: u32 = 0x8032_0009;

fn guid_eq(a: &GUID, b: &GUID) -> bool {
    a.data1 == b.data1 && a.data2 == b.data2 && a.data3 == b.data3 && a.data4 == b.data4
}

pub fn describe(code: u32) -> String {
    match code {
        5 | 0x8007_0005 => "administrator rights are needed (run Citadel as administrator)".into(),
        0x8032_0006 => "the filtering service (Base Filtering Engine) is not running".into(),
        0x8032_000B => "a filter could not be added because a value was not valid".into(),
        c => format!("Windows error 0x{c:08X}"),
    }
}

pub struct Engine(HANDLE);

impl Engine {
    pub fn open() -> Result<Engine, String> {
        unsafe {
            let mut session: FWPM_SESSION0 = std::mem::zeroed();
            session.txnWaitTimeoutInMSec = 30_000;
            let mut h: HANDLE = null_mut();
            let r = FwpmEngineOpen0(null(), RPC_C_AUTHN_WINNT, null(), &session, &mut h);
            if r != 0 {
                return Err(describe(r));
            }
            Ok(Engine(h))
        }
    }

    /// Citadel's filters: (id, name).
    pub fn our_filters(&self) -> Result<Vec<(u64, GUID, String)>, String> {
        let mut out = vec![];
        unsafe {
            let mut eh: HANDLE = null_mut();
            let r = FwpmFilterCreateEnumHandle0(self.0, null(), &mut eh);
            if r != 0 {
                return Err(describe(r));
            }
            loop {
                let mut entries: *mut *mut FWPM_FILTER0 = null_mut();
                let mut n = 0u32;
                let r = FwpmFilterEnum0(self.0, eh, 512, &mut entries, &mut n);
                if r != 0 {
                    FwpmFilterDestroyEnumHandle0(self.0, eh);
                    return Err(describe(r));
                }
                for i in 0..n as usize {
                    let f = &**entries.add(i);
                    if !f.providerKey.is_null() && guid_eq(&*f.providerKey, &PROVIDER_KEY) {
                        out.push((f.filterId, f.filterKey, sys::from_wide_ptr(f.displayData.name)));
                    }
                }
                if !entries.is_null() {
                    FwpmFreeMemory0(&mut entries as *mut _ as *mut *mut c_void);
                }
                if n < 512 {
                    break;
                }
            }
            FwpmFilterDestroyEnumHandle0(self.0, eh);
        }
        Ok(out)
    }

    fn begin(&self) -> Result<(), String> {
        let r = unsafe { FwpmTransactionBegin0(self.0, 0) };
        if r != 0 {
            return Err(describe(r));
        }
        Ok(())
    }
    fn commit(&self) -> Result<(), String> {
        let r = unsafe { FwpmTransactionCommit0(self.0) };
        if r != 0 {
            unsafe { FwpmTransactionAbort0(self.0) };
            return Err(describe(r));
        }
        Ok(())
    }
    fn abort(&self) {
        unsafe { FwpmTransactionAbort0(self.0) };
    }

    fn delete_ours(&self) -> Result<(), String> {
        for (_, key, _) in self.our_filters()? {
            let r = unsafe { FwpmFilterDeleteByKey0(self.0, &key) };
            if r != 0 && r != 0x8032_0003 {
                return Err(describe(r));
            }
        }
        Ok(())
    }

    fn ensure_provider(&self) -> Result<(), String> {
        unsafe {
            let mut name = wide("Citadel");
            let mut desc = wide("Citadel firewall");
            let mut p: FWPM_PROVIDER0 = std::mem::zeroed();
            p.providerKey = PROVIDER_KEY;
            p.displayData.name = name.as_mut_ptr();
            p.displayData.description = desc.as_mut_ptr();
            p.flags = FWPM_PROVIDER_FLAG_PERSISTENT;
            let r = FwpmProviderAdd0(self.0, &p, null_mut());
            if r != 0 && r != FWP_E_ALREADY_EXISTS {
                return Err(describe(r));
            }
            let mut sname = wide("Citadel filters");
            let mut s: FWPM_SUBLAYER0 = std::mem::zeroed();
            let mut pk = PROVIDER_KEY;
            s.subLayerKey = SUBLAYER_KEY;
            s.displayData.name = sname.as_mut_ptr();
            s.displayData.description = desc.as_mut_ptr();
            s.flags = FWPM_SUBLAYER_FLAG_PERSISTENT;
            s.providerKey = &mut pk;
            s.weight = 0xFFFF; // highest weight: Citadel's sublayer is evaluated first
            let r = FwpmSubLayerAdd0(self.0, &s, null_mut());
            if r != 0 && r != FWP_E_ALREADY_EXISTS {
                return Err(describe(r));
            }
        }
        Ok(())
    }
}

impl Drop for Engine {
    fn drop(&mut self) {
        unsafe { FwpmEngineClose0(self.0) };
    }
}

/// Keeps every buffer a filter points at alive until it is added.
#[derive(Default)]
struct Store {
    bytes: Vec<Box<[u8]>>,
    blobs: Vec<Box<FWP_BYTE_BLOB>>,
    v4: Vec<Box<FWP_V4_ADDR_AND_MASK>>,
    v6: Vec<Box<FWP_V6_ADDR_AND_MASK>>,
    ranges: Vec<Box<FWP_RANGE0>>,
}

impl Store {
    fn blob(&mut self, data: &[u8]) -> *mut FWP_BYTE_BLOB {
        let mut b: Box<[u8]> = data.to_vec().into_boxed_slice();
        let blob = Box::new(FWP_BYTE_BLOB {
            size: b.len() as u32,
            data: b.as_mut_ptr(),
        });
        self.bytes.push(b);
        self.blobs.push(blob);
        &mut **self.blobs.last_mut().unwrap()
    }
    fn raw(&mut self, data: &[u8]) -> *mut u8 {
        let mut b: Box<[u8]> = data.to_vec().into_boxed_slice();
        let p = b.as_mut_ptr();
        self.bytes.push(b);
        p
    }
}

/// Turns apps into the identity WFP matches on. Cached per install.
#[derive(Default)]
pub struct Resolver {
    cache: HashMap<String, Option<Vec<u8>>>,
}

impl Resolver {
    fn get(&mut self, who: &Who) -> Option<Vec<u8>> {
        let key = format!("{who:?}").to_lowercase();
        if let Some(v) = self.cache.get(&key) {
            return v.clone();
        }
        let v = match who {
            Who::File(p) => app_id(p),
            Who::System => Some(
                "System"
                    .encode_utf16()
                    .chain(std::iter::once(0))
                    .flat_map(|c| c.to_le_bytes())
                    .collect(),
            ),
            Who::Service(n) => sys::service_sd(n),
            Who::Uwp(s) => sys::package_sid(s),
        };
        self.cache.insert(key, v.clone());
        v
    }
}

fn app_id(path: &str) -> Option<Vec<u8>> {
    if !std::path::Path::new(path).exists() {
        return None;
    }
    unsafe {
        let w = wide(path);
        let mut blob: *mut FWP_BYTE_BLOB = null_mut();
        if FwpmGetAppIdFromFileName0(w.as_ptr(), &mut blob) != 0 || blob.is_null() {
            return None;
        }
        let v = std::slice::from_raw_parts((*blob).data, (*blob).size as usize).to_vec();
        FwpmFreeMemory0(&mut blob as *mut _ as *mut *mut c_void);
        Some(v)
    }
}

fn layer_key(l: Layer) -> GUID {
    match l {
        Layer::ConnectV4 => FWPM_LAYER_ALE_AUTH_CONNECT_V4,
        Layer::ConnectV6 => FWPM_LAYER_ALE_AUTH_CONNECT_V6,
        Layer::RecvV4 => FWPM_LAYER_ALE_AUTH_RECV_ACCEPT_V4,
        Layer::RecvV6 => FWPM_LAYER_ALE_AUTH_RECV_ACCEPT_V6,
    }
}

unsafe fn flags_cond(match_type: FWP_MATCH_TYPE, flags: u32) -> FWPM_FILTER_CONDITION0 {
    let mut c: FWPM_FILTER_CONDITION0 = std::mem::zeroed();
    c.fieldKey = FWPM_CONDITION_FLAGS;
    c.matchType = match_type;
    c.conditionValue.r#type = FWP_UINT32;
    c.conditionValue.Anonymous.uint32 = flags;
    c
}

/// Start-up (boot-time) and port-scan filters, following Microsoft's
/// "Preventing port scanning" guidance (the approach the original uses too).
unsafe fn add_special(engine: &Engine, sp: plan::Special, persistent: bool) -> Result<(u64, String), String> {
    use plan::Special;
    let loopbacks = FWP_CONDITION_FLAG_IS_LOOPBACK | FWP_CONDITION_FLAG_IS_APPCONTAINER_LOOPBACK;
    let mut conds: Vec<FWPM_FILTER_CONDITION0> = vec![];
    let mut callout: Option<GUID> = None;
    let mut boot = false;
    let (name, layer, block, weight) = match sp {
        Special::BootBlock(l) => {
            boot = true;
            ("Start-up protection: block", layer_key(l), true, plan::W_CATCH_ALL)
        }
        Special::BootLoopback(l) => {
            boot = true;
            conds.push(flags_cond(FWP_MATCH_FLAGS_ALL_SET, FWP_CONDITION_FLAG_IS_LOOPBACK));
            ("Start-up protection: allow loopback", layer_key(l), false, plan::W_IMPORTANT)
        }
        Special::IcmpError { v6 } => {
            conds.push(flags_cond(FWP_MATCH_FLAGS_NONE_SET, loopbacks));
            // At this layer the ICMP type sits in the local-port field: 3 = v4 / 1 = v6 "destination unreachable".
            let mut t: FWPM_FILTER_CONDITION0 = std::mem::zeroed();
            t.fieldKey = FWPM_CONDITION_IP_LOCAL_PORT;
            t.matchType = FWP_MATCH_EQUAL;
            t.conditionValue.r#type = FWP_UINT16;
            t.conditionValue.Anonymous.uint16 = if v6 { 1 } else { 3 };
            conds.push(t);
            let layer = if v6 { FWPM_LAYER_OUTBOUND_ICMP_ERROR_V6 } else { FWPM_LAYER_OUTBOUND_ICMP_ERROR_V4 };
            ("Port-scan protection: no ICMP errors", layer, true, plan::W_IPV6_BLOCK)
        }
        Special::SilentDrop { v6 } => {
            conds.push(flags_cond(FWP_MATCH_FLAGS_NONE_SET, loopbacks | FWP_CONDITION_FLAG_IS_IPSEC_SECURED));
            callout = Some(if v6 {
                FWPM_CALLOUT_WFP_TRANSPORT_LAYER_V6_SILENT_DROP
            } else {
                FWPM_CALLOUT_WFP_TRANSPORT_LAYER_V4_SILENT_DROP
            });
            let layer = if v6 { FWPM_LAYER_INBOUND_TRANSPORT_V6_DISCARD } else { FWPM_LAYER_INBOUND_TRANSPORT_V4_DISCARD };
            ("Port-scan protection: silent drop", layer, true, plan::W_IPV6_BLOCK)
        }
    };
    let mut wname = wide(name);
    let mut desc = wide("Citadel");
    let mut pk = PROVIDER_KEY;
    let mut f: FWPM_FILTER0 = std::mem::zeroed();
    f.displayData.name = wname.as_mut_ptr();
    f.displayData.description = desc.as_mut_ptr();
    f.flags = if boot {
        FWPM_FILTER_FLAG_BOOTTIME
    } else if persistent {
        FWPM_FILTER_FLAG_PERSISTENT
    } else {
        FWPM_FILTER_FLAG_NONE
    };
    f.providerKey = &mut pk;
    f.layerKey = layer;
    f.subLayerKey = SUBLAYER_KEY;
    f.weight.r#type = FWP_UINT8;
    f.weight.Anonymous.uint8 = weight;
    f.numFilterConditions = conds.len() as u32;
    f.filterCondition = if conds.is_empty() { null_mut() } else { conds.as_mut_ptr() };
    match callout {
        Some(key) => {
            f.action.r#type = FWP_ACTION_CALLOUT_TERMINATING;
            f.action.Anonymous.calloutKey = key;
        }
        None => f.action.r#type = if block { FWP_ACTION_BLOCK } else { FWP_ACTION_PERMIT },
    }
    let mut id = 0u64;
    let r = FwpmFilterAdd0(engine.0, &f, null_mut(), &mut id);
    if r != 0 {
        return Err(format!("{name} ({})", describe(r)));
    }
    Ok((id, name.to_string()))
}

fn v4_mask(prefix: u8) -> u32 {
    if prefix == 0 {
        0
    } else {
        u32::MAX << (32 - prefix as u32)
    }
}

unsafe fn cond_value(store: &mut Store, field: GUID, a: &Addr) -> FWPM_FILTER_CONDITION0 {
    let mut c: FWPM_FILTER_CONDITION0 = std::mem::zeroed();
    c.fieldKey = field;
    match *a {
        Addr::V4Net(ip, prefix) => {
            c.matchType = FWP_MATCH_EQUAL;
            c.conditionValue.r#type = FWP_V4_ADDR_MASK;
            store.v4.push(Box::new(FWP_V4_ADDR_AND_MASK {
                addr: ip & v4_mask(prefix),
                mask: v4_mask(prefix),
            }));
            c.conditionValue.Anonymous.v4AddrMask = &mut **store.v4.last_mut().unwrap();
        }
        Addr::V4Range(lo, hi) => {
            c.matchType = FWP_MATCH_RANGE;
            c.conditionValue.r#type = FWP_RANGE_TYPE;
            let mut r: FWP_RANGE0 = std::mem::zeroed();
            r.valueLow.r#type = FWP_UINT32;
            r.valueLow.Anonymous.uint32 = lo.min(hi);
            r.valueHigh.r#type = FWP_UINT32;
            r.valueHigh.Anonymous.uint32 = lo.max(hi);
            store.ranges.push(Box::new(r));
            c.conditionValue.Anonymous.rangeValue = &mut **store.ranges.last_mut().unwrap();
        }
        Addr::V6Net(ip, prefix) => {
            c.matchType = FWP_MATCH_EQUAL;
            c.conditionValue.r#type = FWP_V6_ADDR_MASK;
            store.v6.push(Box::new(FWP_V6_ADDR_AND_MASK {
                addr: ip,
                prefixLength: prefix,
            }));
            c.conditionValue.Anonymous.v6AddrMask = &mut **store.v6.last_mut().unwrap();
        }
    }
    c
}

unsafe fn port_value(store: &mut Store, field: GUID, lo: u16, hi: u16) -> FWPM_FILTER_CONDITION0 {
    let mut c: FWPM_FILTER_CONDITION0 = std::mem::zeroed();
    c.fieldKey = field;
    if lo == hi {
        c.matchType = FWP_MATCH_EQUAL;
        c.conditionValue.r#type = FWP_UINT16;
        c.conditionValue.Anonymous.uint16 = lo;
    } else {
        c.matchType = FWP_MATCH_RANGE;
        c.conditionValue.r#type = FWP_RANGE_TYPE;
        let mut r: FWP_RANGE0 = std::mem::zeroed();
        r.valueLow.r#type = FWP_UINT16;
        r.valueLow.Anonymous.uint16 = lo;
        r.valueHigh.r#type = FWP_UINT16;
        r.valueHigh.Anonymous.uint16 = hi;
        store.ranges.push(Box::new(r));
        c.conditionValue.Anonymous.rangeValue = &mut **store.ranges.last_mut().unwrap();
    }
    c
}

/// Adds one filter. Returns Ok(None) when it names apps none of which could be found
/// (such a filter is skipped rather than widened to every app).
unsafe fn add_filter(
    engine: &Engine,
    spec: &FilterSpec,
    resolver: &mut Resolver,
    persistent: bool,
) -> Result<Option<u64>, String> {
    let mut store = Store::default();
    let mut conds: Vec<FWPM_FILTER_CONDITION0> = vec![];
    let mut wanted_apps = 0;
    let mut found_apps = 0;
    for c in &spec.conds {
        match c {
            Cond::App(who) => {
                wanted_apps += 1;
                let Some(data) = resolver.get(who) else { continue };
                found_apps += 1;
                let mut fc: FWPM_FILTER_CONDITION0 = std::mem::zeroed();
                fc.matchType = FWP_MATCH_EQUAL;
                match who {
                    Who::File(_) | Who::System => {
                        fc.fieldKey = FWPM_CONDITION_ALE_APP_ID;
                        fc.conditionValue.r#type = FWP_BYTE_BLOB_TYPE;
                        fc.conditionValue.Anonymous.byteBlob = store.blob(&data);
                    }
                    Who::Service(_) => {
                        fc.fieldKey = FWPM_CONDITION_ALE_USER_ID;
                        fc.conditionValue.r#type = FWP_SECURITY_DESCRIPTOR_TYPE;
                        fc.conditionValue.Anonymous.sd = store.blob(&data);
                    }
                    Who::Uwp(_) => {
                        fc.fieldKey = FWPM_CONDITION_ALE_PACKAGE_ID;
                        fc.conditionValue.r#type = FWP_SID;
                        fc.conditionValue.Anonymous.sid = store.raw(&data) as *mut _;
                    }
                }
                conds.push(fc);
            }
            Cond::Remote(a) => conds.push(cond_value(&mut store, FWPM_CONDITION_IP_REMOTE_ADDRESS, a)),
            Cond::Local(a) => conds.push(cond_value(&mut store, FWPM_CONDITION_IP_LOCAL_ADDRESS, a)),
            Cond::RemotePort(lo, hi) => conds.push(port_value(&mut store, FWPM_CONDITION_IP_REMOTE_PORT, *lo, *hi)),
            Cond::LocalPort(lo, hi) => conds.push(port_value(&mut store, FWPM_CONDITION_IP_LOCAL_PORT, *lo, *hi)),
            Cond::Protocol(p) => {
                let mut fc: FWPM_FILTER_CONDITION0 = std::mem::zeroed();
                fc.fieldKey = FWPM_CONDITION_IP_PROTOCOL;
                fc.matchType = FWP_MATCH_EQUAL;
                fc.conditionValue.r#type = FWP_UINT8;
                fc.conditionValue.Anonymous.uint8 = *p;
                conds.push(fc);
            }
            Cond::Loopback => {
                let mut fc: FWPM_FILTER_CONDITION0 = std::mem::zeroed();
                fc.fieldKey = FWPM_CONDITION_FLAGS;
                fc.matchType = FWP_MATCH_FLAGS_ALL_SET;
                fc.conditionValue.r#type = FWP_UINT32;
                fc.conditionValue.Anonymous.uint32 = FWP_CONDITION_FLAG_IS_LOOPBACK;
                conds.push(fc);
            }
        }
    }
    if wanted_apps > 0 && found_apps == 0 {
        return Ok(None);
    }

    let mut name = wide(&spec.name);
    let mut desc = wide("Citadel");
    let mut pk = PROVIDER_KEY;
    let mut f: FWPM_FILTER0 = std::mem::zeroed();
    f.displayData.name = name.as_mut_ptr();
    f.displayData.description = desc.as_mut_ptr();
    f.flags = if persistent { FWPM_FILTER_FLAG_PERSISTENT } else { FWPM_FILTER_FLAG_NONE };
    f.providerKey = &mut pk;
    f.layerKey = layer_key(spec.layer);
    f.subLayerKey = SUBLAYER_KEY;
    f.weight.r#type = FWP_UINT8;
    f.weight.Anonymous.uint8 = spec.weight;
    f.numFilterConditions = conds.len() as u32;
    f.filterCondition = if conds.is_empty() { null_mut() } else { conds.as_mut_ptr() };
    f.action.r#type = if spec.block { FWP_ACTION_BLOCK } else { FWP_ACTION_PERMIT };
    let mut id = 0u64;
    let r = FwpmFilterAdd0(engine.0, &f, null_mut(), &mut id);
    drop(store);
    if r != 0 {
        return Err(format!("\"{}\": {}", spec.name, describe(r)));
    }
    Ok(Some(id))
}

pub struct InstallReport {
    pub installed: usize,
    pub skipped: Vec<String>,
    pub names: HashMap<u64, String>,
}

/// Replaces Citadel's filters with the ones the profile describes, in one transaction.
pub fn install(profile: &Profile) -> Result<InstallReport, String> {
    let engine = Engine::open()?;
    let specs = plan::build(profile);
    engine.begin()?;
    let result = (|| -> Result<InstallReport, String> {
        engine.ensure_provider()?;
        engine.delete_ours()?;
        let mut resolver = Resolver::default();
        let mut rep = InstallReport { installed: 0, skipped: vec![], names: HashMap::new() };
        for spec in &specs {
            match unsafe { add_filter(&engine, spec, &mut resolver, profile.settings.permanent)? } {
                Some(id) => {
                    rep.installed += 1;
                    rep.names.insert(id, spec.name.clone());
                }
                None => {
                    if !rep.skipped.contains(&spec.name) {
                        rep.skipped.push(spec.name.clone());
                    }
                }
            }
        }
        // Start-up and port-scan protection; if Windows refuses one, the rest still go in.
        for sp in plan::special(profile) {
            match unsafe { add_special(&engine, sp, profile.settings.permanent) } {
                Ok((id, name)) => {
                    rep.installed += 1;
                    rep.names.insert(id, name);
                }
                Err(e) => rep.skipped.push(e),
            }
        }
        Ok(rep)
    })();
    match result {
        Ok(rep) => {
            engine.commit()?;
            Ok(rep)
        }
        Err(e) => {
            engine.abort();
            Err(e)
        }
    }
}

/// Removes every Citadel filter (network access returns to normal).
pub fn uninstall() -> Result<(), String> {
    let engine = Engine::open()?;
    engine.begin()?;
    if let Err(e) = engine.delete_ours() {
        engine.abort();
        return Err(e);
    }
    unsafe {
        FwpmSubLayerDeleteByKey0(engine.0, &SUBLAYER_KEY);
        FwpmProviderDeleteByKey0(engine.0, &PROVIDER_KEY);
    }
    engine.commit()
}

/// Installed filters by id, or an error when Windows won't tell (no rights).
pub fn installed() -> Result<HashMap<u64, String>, String> {
    let engine = Engine::open()?;
    Ok(engine.our_filters()?.into_iter().map(|(id, _, n)| (id, n)).collect())
}

/// Citadel's installed filters that name this program, as "name (allow/block)".
/// Used by "Check access" to compare what Windows enforces with what the profile says.
pub fn filters_for_app(path: &str) -> Result<Vec<String>, String> {
    let Some(want) = app_id(path) else {
        return Err("Windows can't find this program file".into());
    };
    let engine = Engine::open()?;
    let mut out = vec![];
    unsafe {
        let mut eh: HANDLE = null_mut();
        let r = FwpmFilterCreateEnumHandle0(engine.0, null(), &mut eh);
        if r != 0 {
            return Err(describe(r));
        }
        loop {
            let mut entries: *mut *mut FWPM_FILTER0 = null_mut();
            let mut n = 0u32;
            if FwpmFilterEnum0(engine.0, eh, 512, &mut entries, &mut n) != 0 {
                break;
            }
            for i in 0..n as usize {
                let f = &**entries.add(i);
                if f.providerKey.is_null() || !guid_eq(&*f.providerKey, &PROVIDER_KEY) || f.filterCondition.is_null() {
                    continue;
                }
                let conds = std::slice::from_raw_parts(f.filterCondition, f.numFilterConditions as usize);
                let names_it = conds.iter().any(|c| {
                    guid_eq(&c.fieldKey, &FWPM_CONDITION_ALE_APP_ID)
                        && c.conditionValue.r#type == FWP_BYTE_BLOB_TYPE
                        && !c.conditionValue.Anonymous.byteBlob.is_null()
                        && {
                            let b = &*c.conditionValue.Anonymous.byteBlob;
                            std::slice::from_raw_parts(b.data, b.size as usize) == want.as_slice()
                        }
                });
                if names_it {
                    let action = if f.action.r#type == FWP_ACTION_PERMIT { "allow" } else { "block" };
                    let v6 = guid_eq(&f.layerKey, &FWPM_LAYER_ALE_AUTH_CONNECT_V6) || guid_eq(&f.layerKey, &FWPM_LAYER_ALE_AUTH_RECV_ACCEPT_V6);
                    out.push(format!("{} ({action}, IPv{})", sys::from_wide_ptr(f.displayData.name), if v6 { 6 } else { 4 }));
                }
            }
            if !entries.is_null() {
                FwpmFreeMemory0(&mut entries as *mut _ as *mut *mut c_void);
            }
            if n < 512 {
                break;
            }
        }
        FwpmFilterDestroyEnumHandle0(engine.0, eh);
    }
    out.sort();
    out.dedup();
    Ok(out)
}

// ---------------------------------------------------------------- blocked packets

#[derive(Clone, Debug)]
pub struct DropEvent {
    pub time: i64,
    pub path: String,
    pub local: String,
    pub remote: String,
    pub remote_ip: String,
    pub remote_port: u16,
    pub protocol: u8,
    pub filter_id: u64,
    pub inbound: bool,
    /// True for a connection seen open in the connection table (see "Show allowed connections").
    pub allowed: bool,
}

static EVENTS: Mutex<Vec<DropEvent>> = Mutex::new(Vec::new());
/// Called after each new drop event so the window shows it at once instead of on its next tick.
static WAKE: std::sync::OnceLock<Box<dyn Fn() + Send + Sync>> = std::sync::OnceLock::new();

pub fn set_waker(f: impl Fn() + Send + Sync + 'static) {
    let _ = WAKE.set(Box::new(f));
}

/// Most blocked-connection events handled in one second. A busy PC, or programs that try again
/// at once after every block, can produce thousands a second. Past this number the extra events
/// are counted and skipped before any work is done on them, so watching the packets can't use up
/// the processor. The ones that are kept still show which apps and addresses are involved.
const MAX_EVENTS_PER_SEC: u32 = 500;
static SKIPPED: AtomicU64 = AtomicU64::new(0);
static WINDOW_SEC: AtomicU64 = AtomicU64::new(0);
static WINDOW_COUNT: AtomicU32 = AtomicU32::new(0);

/// A flood: more than `FLOOD_PER_SEC` events in a second (counted before the limit above skips
/// any), for `FLOOD_SECONDS` seconds in a row. Skipping events in Citadel does not help Windows'
/// own firewall service, which still has to produce and deliver every one of them. So Citadel
/// stops listening for a while (see `flood_tripped`) and switches Windows' collection off.
const FLOOD_PER_SEC: u32 = 1500;
const FLOOD_SECONDS: u32 = 5;
static RATE_SEC: AtomicU64 = AtomicU64::new(0);
static RATE_COUNT: AtomicU32 = AtomicU32::new(0);
static RATE_HOT: AtomicU32 = AtomicU32::new(0);
static RATE_PEAK: AtomicU32 = AtomicU32::new(0);
static FLOODED: AtomicBool = AtomicBool::new(false);
static EVENTS_TOTAL: AtomicU64 = AtomicU64::new(0);
static CLOCK: std::sync::OnceLock<std::time::Instant> = std::sync::OnceLock::new();

/// Lets `max` events through in each one-second window; false once the window is full.
fn admit(window: &AtomicU64, count: &AtomicU32, now_sec: u64, max: u32) -> bool {
    if window.load(Ordering::Relaxed) != now_sec {
        window.store(now_sec, Ordering::Relaxed);
        count.store(0, Ordering::Relaxed);
    }
    count.fetch_add(1, Ordering::Relaxed) < max
}

/// Counts every event, also the ones `admit` skips. At the turn of each second, the second that has
/// just ended adds to `hot` if it had more than `hot_at` events, and sets it back to zero if it
/// was quieter (or if whole seconds passed with no events). True once `hot` has reached
/// `trip_after` seconds in a row.
fn count_rate(
    window: &AtomicU64,
    count: &AtomicU32,
    hot: &AtomicU32,
    peak: &AtomicU32,
    now_sec: u64,
    hot_at: u32,
    trip_after: u32,
) -> bool {
    let before = window.load(Ordering::Relaxed);
    if before != now_sec {
        window.store(now_sec, Ordering::Relaxed);
        let n = count.swap(0, Ordering::Relaxed);
        peak.fetch_max(n, Ordering::Relaxed);
        if n > hot_at {
            hot.fetch_add(1, Ordering::Relaxed);
        } else {
            hot.store(0, Ordering::Relaxed);
        }
        // A second with no events at all in between ends the run.
        if now_sec > before + 1 {
            hot.store(0, Ordering::Relaxed);
        }
    }
    count.fetch_add(1, Ordering::Relaxed);
    hot.load(Ordering::Relaxed) >= trip_after
}

/// How many blocked-connection events Windows has delivered since Citadel started (skipped ones too).
pub fn total_events() -> u64 {
    EVENTS_TOTAL.load(Ordering::Relaxed)
}

/// How many events were skipped because of the limit since Citadel started.
pub fn skipped_events() -> u64 {
    SKIPPED.load(Ordering::Relaxed)
}

/// True once blocked connections have come in at a flood rate for several seconds in a row.
pub fn flood_tripped() -> bool {
    FLOODED.load(Ordering::Relaxed)
}

/// Starts the flood count again (before listening is switched back on).
pub fn reset_flood() {
    FLOODED.store(false, Ordering::Relaxed);
    RATE_HOT.store(0, Ordering::Relaxed);
}

/// The most blocked connections seen in one second since Citadel started.
pub fn peak_rate() -> u32 {
    RATE_PEAK.load(Ordering::Relaxed)
}

/// Switches Windows' collection of network events on or off for the whole PC.
pub fn set_collect(on: bool) -> Result<(), String> {
    let engine = Engine::open()?;
    unsafe {
        let mut v: FWP_VALUE0 = std::mem::zeroed();
        v.r#type = FWP_UINT32;
        v.Anonymous.uint32 = on as u32;
        let r = FwpmEngineSetOption0(engine.0, FWPM_ENGINE_COLLECT_NET_EVENTS, &v);
        if r != 0 {
            return Err(describe(r));
        }
    }
    Ok(())
}

pub fn take_events() -> Vec<DropEvent> {
    std::mem::take(&mut *EVENTS.lock().unwrap())
}

fn filetime_to_unix(ft: windows_sys::Win32::Foundation::FILETIME) -> i64 {
    let t = ((ft.dwHighDateTime as u64) << 32) | ft.dwLowDateTime as u64;
    (t / 10_000_000) as i64 - 11_644_473_600
}

unsafe extern "system" fn on_event(_ctx: *mut c_void, ev: *const FWPM_NET_EVENT2) {
    if ev.is_null() {
        return;
    }
    let ev = &*ev;
    if ev.r#type != FWPM_NET_EVENT_TYPE_CLASSIFY_DROP {
        return;
    }
    let sec = CLOCK.get_or_init(std::time::Instant::now).elapsed().as_secs();
    EVENTS_TOTAL.fetch_add(1, Ordering::Relaxed);
    if count_rate(&RATE_SEC, &RATE_COUNT, &RATE_HOT, &RATE_PEAK, sec, FLOOD_PER_SEC, FLOOD_SECONDS) {
        FLOODED.store(true, Ordering::Relaxed);
    }
    if !admit(&WINDOW_SEC, &WINDOW_COUNT, sec, MAX_EVENTS_PER_SEC) {
        SKIPPED.fetch_add(1, Ordering::Relaxed);
        return;
    }
    let d = ev.Anonymous.classifyDrop;
    if d.is_null() {
        return;
    }
    let (filter_id, direction, allowed) = ((*d).filterId, (*d).msFwpDirection, false);
    let h = &ev.header;
    let (local_ip, remote_ip) = if h.ipVersion == FWP_IP_VERSION_V4 {
        (
            Ipv4Addr::from(h.Anonymous1.localAddrV4).to_string(),
            Ipv4Addr::from(h.Anonymous2.remoteAddrV4).to_string(),
        )
    } else {
        (
            format!("[{}]", Ipv6Addr::from(h.Anonymous1.localAddrV6.byteArray16)),
            format!("[{}]", Ipv6Addr::from(h.Anonymous2.remoteAddrV6.byteArray16)),
        )
    };
    let mut path = String::new();
    if h.flags & FWPM_NET_EVENT_FLAG_APP_ID_SET != 0 && !h.appId.data.is_null() {
        let n = h.appId.size as usize / 2;
        let w = std::slice::from_raw_parts(h.appId.data as *const u16, n);
        let s = String::from_utf16_lossy(w).trim_end_matches('\0').to_string();
        path = sys::device_to_dos(&s);
    }
    let e = DropEvent {
        time: filetime_to_unix(h.timeStamp),
        path,
        // ICMP (ping and network messages) has no ports, so none are shown.
        local: if matches!(h.ipProtocol, 1 | 58) { local_ip.clone() } else { format!("{local_ip}:{}", h.localPort) },
        remote: if matches!(h.ipProtocol, 1 | 58) { remote_ip.clone() } else { format!("{remote_ip}:{}", h.remotePort) },
        remote_ip,
        remote_port: h.remotePort,
        protocol: h.ipProtocol,
        filter_id,
        // Drop events report 0x3900 for inbound (FWP_DIRECTION_IN).
        inbound: matches!(direction, 0x3900 | 1),
        allowed,
    };
    if let Ok(mut q) = EVENTS.lock() {
        if q.len() < 5000 {
            q.push(e);
        }
    }
    if let Some(wake) = WAKE.get() {
        wake();
    }
}

pub struct Monitor {
    engine: Engine,
    handle: HANDLE,
}

unsafe impl Send for Monitor {}

impl Monitor {
    pub fn start() -> Result<Monitor, String> {
        let engine = Engine::open()?;
        unsafe {
            let mut v: FWP_VALUE0 = std::mem::zeroed();
            v.r#type = FWP_UINT32;
            v.Anonymous.uint32 = 1;
            let r = FwpmEngineSetOption0(engine.0, FWPM_ENGINE_COLLECT_NET_EVENTS, &v);
            if r != 0 {
                return Err(describe(r));
            }
            let mut tmpl: FWPM_NET_EVENT_ENUM_TEMPLATE0 = std::mem::zeroed();
            let mut sub: FWPM_NET_EVENT_SUBSCRIPTION0 = std::mem::zeroed();
            sub.enumTemplate = &mut tmpl;
            let mut h: HANDLE = null_mut();
            let r = FwpmNetEventSubscribe1(engine.0, &sub, Some(on_event), null(), &mut h);
            if r != 0 {
                return Err(describe(r));
            }
            Ok(Monitor { engine, handle: h })
        }
    }
}

impl Drop for Monitor {
    fn drop(&mut self) {
        unsafe { FwpmNetEventUnsubscribe0(self.engine.0, self.handle) };
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn event_limit_lets_a_window_fill_then_resets() {
        let (w, c) = (AtomicU64::new(0), AtomicU32::new(0));
        let ok = (0..10).filter(|_| admit(&w, &c, 5, 4)).count();
        assert_eq!(ok, 4, "only 4 of 10 events fit in one second");
        // The next second starts again from zero.
        assert!(admit(&w, &c, 6, 4));
        assert_eq!((0..10).filter(|_| admit(&w, &c, 6, 4)).count(), 3);
    }

    fn rate_state() -> (AtomicU64, AtomicU32, AtomicU32, AtomicU32) {
        (AtomicU64::new(0), AtomicU32::new(0), AtomicU32::new(0), AtomicU32::new(0))
    }

    #[test]
    fn five_busy_seconds_in_a_row_are_a_flood() {
        let (w, c, h, p) = rate_state();
        for sec in 0..5u64 {
            for _ in 0..2000 {
                assert!(!count_rate(&w, &c, &h, &p, sec, 1500, 5), "not yet: second {sec}");
            }
        }
        // The first event of the next second shows that the fifth busy second is complete.
        assert!(count_rate(&w, &c, &h, &p, 5, 1500, 5));
        assert!(p.load(Ordering::Relaxed) >= 2000);
    }

    #[test]
    fn a_quiet_second_starts_the_count_again() {
        let (w, c, h, p) = rate_state();
        for sec in 0..3u64 {
            for _ in 0..2000 {
                count_rate(&w, &c, &h, &p, sec, 1500, 5);
            }
        }
        for _ in 0..10 {
            count_rate(&w, &c, &h, &p, 3, 1500, 5);
        }
        for sec in 4..8u64 {
            for _ in 0..2000 {
                assert!(!count_rate(&w, &c, &h, &p, sec, 1500, 5), "only {} busy seconds since the quiet one", sec - 3);
            }
        }
        assert!(!count_rate(&w, &c, &h, &p, 8, 1500, 5));
    }

    #[test]
    fn a_gap_in_the_events_is_not_a_run() {
        let (w, c, h, p) = rate_state();
        // Busy seconds 0, 1 and 2, nothing at all in seconds 3 to 9, then busy seconds again.
        for sec in [0u64, 1, 2, 10, 11, 12] {
            for _ in 0..2000 {
                assert!(!count_rate(&w, &c, &h, &p, sec, 1500, 5));
            }
        }
        assert!(!count_rate(&w, &c, &h, &p, 13, 1500, 5), "three plus three busy seconds are not five in a row");
    }
}
