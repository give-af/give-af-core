use std::path::Path;

pub const GAF_PASS: u32 = 0;
pub const GAF_DROP: u32 = 1;

#[repr(C)]
pub struct CPlugin {
    pub name: *const std::ffi::c_char,
    pub on_flow_open: Option<unsafe extern "C" fn(*mut CPlugin) -> *mut std::ffi::c_void>,
    pub on_flow_close: Option<unsafe extern "C" fn(*mut CPlugin, *mut std::ffi::c_void)>,
    pub on_packet: unsafe extern "C" fn(
        *mut CPlugin,
        *mut std::ffi::c_void,
        u32,
        u32,
        u8,
        *const u8,
        usize,
    ) -> u32,
}

/// Raw per-flow context pointer handed out by a plugin. The plugin contract
/// guarantees it is only used from the owning flow.
#[derive(Clone, Copy)]
pub struct FlowPtr(pub *mut std::ffi::c_void);
unsafe impl Send for FlowPtr {}
unsafe impl Sync for FlowPtr {}

pub struct Plugin {
    lib: libloading::Library,
    impl_ptr: *mut CPlugin,
}

// The plugin table lives in the library's static storage; the pointer is
// valid as long as the library is loaded.
unsafe impl Send for Plugin {}
unsafe impl Sync for Plugin {}

impl Plugin {
    pub fn load(path: &Path) -> Result<Plugin, String> {
        let lib = unsafe { libloading::Library::new(path) }.map_err(|e| format!("load {}: {e}", path.display()))?;
        let init: libloading::Symbol<unsafe extern "C" fn() -> *mut CPlugin> =
            unsafe { lib.get(b"gaf_plugin_init") }.map_err(|_| "missing gaf_plugin_init export".to_string())?;
        let impl_ptr = unsafe { init() };
        if impl_ptr.is_null() {
            return Err("gaf_plugin_init returned null".to_string());
        }
        Ok(Plugin { lib, impl_ptr })
    }

    pub fn name(&self) -> String {
        unsafe {
            let p = &*self.impl_ptr;
            if p.name.is_null() {
                return "<unnamed>".to_string();
            }
            std::ffi::CStr::from_ptr(p.name).to_string_lossy().into_owned()
        }
    }

    pub fn flow_open(&self) -> Option<FlowPtr> {
        unsafe {
            let p = &*self.impl_ptr;
            match p.on_flow_open {
                Some(f) => Some(FlowPtr(f(self.impl_ptr))),
                None => None,
            }
        }
    }

    pub fn flow_close(&self, flow: Option<FlowPtr>) {
        unsafe {
            let p = &*self.impl_ptr;
            if let Some(f) = p.on_flow_close {
                f(self.impl_ptr, flow.map(|f| f.0).unwrap_or(std::ptr::null_mut()));
            }
        }
    }

    /// Returns true if the plugin wants to drop the packet.
    pub fn on_packet(&self, flow: Option<FlowPtr>, state: u32, packet_id: u32, direction: u8, data: &[u8]) -> bool {
        unsafe {
            let p = &*self.impl_ptr;
            (p.on_packet)(
                self.impl_ptr,
                flow.map(|f| f.0).unwrap_or(std::ptr::null_mut()),
                state,
                packet_id,
                direction,
                data.as_ptr(),
                data.len(),
            ) == GAF_DROP
        }
    }
}

impl Drop for Plugin {
    fn drop(&mut self) {
        // library closes on drop; plugin must not be called after this
    }
}

/// Loads all rule libraries (*.so / *.dylib / *.dll) found in `dir`.
pub fn load_dir(dir: &Path) -> Vec<Plugin> {
    let mut out = Vec::new();
    let rd = match std::fs::read_dir(dir) {
        Ok(rd) => rd,
        Err(_) => return out, // no libs dir = no libs
    };
    let mut entries: Vec<_> = rd.filter_map(|e| e.ok()).collect();
    entries.sort_by_key(|e| e.file_name());
    for entry in entries {
        let path = entry.path();
        let ext = path.extension().and_then(|x| x.to_str()).unwrap_or("");
        if !matches!(ext, "so" | "dylib" | "dll") {
            continue;
        }
        match Plugin::load(&path) {
            Ok(p) => out.push(p),
            Err(e) => crate::log_warn!("skipping rule library {}: {e}", path.display()),
        }
    }
    out
}
