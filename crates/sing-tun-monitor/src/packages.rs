//! Android package UID & sharedUserId parser and watcher (`packages.go` / `packages_android.go`).

use std::collections::HashMap;
use std::path::PathBuf;
use std::sync::Arc;

use arc_swap::ArcSwap;
use sing_tun_core::{default_logger, Logger, Result, TunError};

/// Android Binary XML v0 magic header (`"ABX\0"`).
pub const ABX_MAGIC_V0: [u8; 4] = [0x41, 0x42, 0x58, 0x00];

const ABX_START_DOCUMENT: u8 = 0;
const ABX_END_DOCUMENT: u8 = 1;
const ABX_START_TAG: u8 = 2;
const ABX_END_TAG: u8 = 3;
const ABX_TEXT: u8 = 4;
const ABX_CDSECT: u8 = 5;
const ABX_ENTITY_REF: u8 = 6;
const ABX_IGNORABLE_WHITESPACE: u8 = 7;
const ABX_PROCESSING_INSTRUCTION: u8 = 8;
const ABX_COMMENT: u8 = 9;
const ABX_DOCDECL: u8 = 10;
const ABX_ATTRIBUTE: u8 = 15;

const ABX_TYPE_NULL: u8 = 1 << 4;
const ABX_TYPE_STRING: u8 = 2 << 4;
const ABX_TYPE_STRING_INTERNED: u8 = 3 << 4;
const ABX_TYPE_BYTES_HEX: u8 = 4 << 4;
const ABX_TYPE_BYTES_BASE64: u8 = 5 << 4;
const ABX_TYPE_INT: u8 = 6 << 4;
const ABX_TYPE_INT_HEX: u8 = 7 << 4;
const ABX_TYPE_LONG: u8 = 8 << 4;
const ABX_TYPE_LONG_HEX: u8 = 9 << 4;
const ABX_TYPE_FLOAT: u8 = 10 << 4;
const ABX_TYPE_DOUBLE: u8 = 11 << 4;
const ABX_TYPE_BOOLEAN_TRUE: u8 = 12 << 4;
const ABX_TYPE_BOOLEAN_FALSE: u8 = 13 << 4;

const ABX_MAX_UNSIGNED_SHORT: u16 = 0xFFFF;

/// Default Android system `packages.xml` path.
pub const DEFAULT_PACKAGES_XML_PATH: &str = "/data/system/packages.xml";
/// Default Android system `packages.list` fallback path.
pub const DEFAULT_PACKAGES_LIST_PATH: &str = "/data/system/packages.list";

/// Callback invoked whenever the Android package database is loaded or refreshed
/// (`packages.go:PackageManagerCallback`).
pub trait PackageManagerCallback: Send + Sync {
    fn on_packages_updated(&self, packages: usize, shared_users: usize);
}

impl<F> PackageManagerCallback for F
where
    F: Fn(usize, usize) + Send + Sync,
{
    fn on_packages_updated(&self, packages: usize, shared_users: usize) {
        self(packages, shared_users);
    }
}

/// Options for constructing a [`PackageManager`] (`packages.go:PackageManagerOptions`).
#[derive(Clone)]
pub struct PackageManagerOptions {
    pub callback: Option<Arc<dyn PackageManagerCallback>>,
    pub logger: Arc<dyn Logger>,
}

impl Default for PackageManagerOptions {
    fn default() -> Self {
        Self {
            callback: None,
            logger: default_logger(),
        }
    }
}

impl PackageManagerOptions {
    pub fn new(callback: Option<Arc<dyn PackageManagerCallback>>) -> Self {
        Self {
            callback,
            logger: default_logger(),
        }
    }
}

/// Android package-to-UID resolver trait (`packages.go:PackageManager`).
pub trait PackageManager: Send + Sync {
    fn start(&self) -> Result<()>;
    fn close(&self) -> Result<()>;
    fn id_by_package(&self, package_name: &str) -> Option<u32>;
    fn shared_id_by_package(&self, shared_package: &str) -> Option<u32>;
    fn package_by_id(&self, id: u32) -> Option<String>;
    fn shared_package_by_id(&self, id: u32) -> Option<String>;

    /// Returns all package names sharing `id` (`packages.go:PackagesByID`).
    fn packages_by_id(&self, id: u32) -> Option<Vec<String>> {
        self.package_by_id(id).map(|single| vec![single])
    }

    /// Alias for [`Self::shared_id_by_package`] mirroring Go's `IDBySharedPackage`.
    fn id_by_shared_package(&self, shared_package: &str) -> Option<u32> {
        self.shared_id_by_package(shared_package)
    }
}

/// Immutable parsed snapshot of Android packages and shared UIDs.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct PackageTable {
    pub id_by_package: HashMap<String, u32>,
    pub shared_by_package: HashMap<String, u32>,
    pub package_by_id: HashMap<u32, Vec<String>>,
    pub shared_by_id: HashMap<u32, String>,
}

impl PackageTable {
    pub fn package_id_count(&self) -> usize {
        self.package_by_id.len()
    }

    pub fn shared_user_count(&self) -> usize {
        self.shared_by_id.len()
    }
}

/// Creates a platform [`PackageManager`].
///
/// - On Android (`target_os = "android"`), reads `/data/system/packages.xml` (falling back to
///   `/data/system/packages.list`) and watches for updates via `inotify`.
/// - On non-Android platforms, returns `Err(TunError::Unsupported(...))` matching `packages_stub.go`.
pub fn new_package_manager(options: PackageManagerOptions) -> Result<Arc<dyn PackageManager>> {
    #[cfg(target_os = "android")]
    {
        Ok(new_package_manager_with_paths(
            options,
            DEFAULT_PACKAGES_XML_PATH,
            DEFAULT_PACKAGES_LIST_PATH,
        ))
    }

    #[cfg(not(target_os = "android"))]
    {
        let _ = options;
        Err(TunError::Unsupported(
            "Android package manager is only supported on Android",
        ))
    }
}

/// Creates a [`PackageManager`] backed by explicit `packages.xml` and `packages.list` paths.
///
/// Available on all platforms so tests and offline tooling can exercise the full lifecycle.
pub fn new_package_manager_with_paths(
    options: PackageManagerOptions,
    packages_xml_path: impl Into<PathBuf>,
    packages_list_path: impl Into<PathBuf>,
) -> Arc<dyn PackageManager> {
    Arc::new(AndroidPackageManager::new(
        options,
        packages_xml_path.into(),
        packages_list_path.into(),
    ))
}

struct SharedPackageState {
    callback: Option<Arc<dyn PackageManagerCallback>>,
    logger: Arc<dyn Logger>,
    packages_xml_path: PathBuf,
    packages_list_path: PathBuf,
    packages: ArcSwap<PackageTable>,
}

impl SharedPackageState {
    fn update_packages(&self) -> Result<()> {
        let table = match std::fs::read(&self.packages_xml_path) {
            Ok(xml_bytes) => parse_packages_xml(&xml_bytes)?,
            Err(xml_err) => match std::fs::read_to_string(&self.packages_list_path) {
                Ok(list_text) => parse_packages_list(&list_text)?,
                Err(_) => return Err(xml_err.into()),
            },
        };
        let pkg_ids = table.package_id_count();
        let shared_ids = table.shared_user_count();
        self.packages.store(Arc::new(table));
        if let Some(cb) = &self.callback {
            cb.on_packages_updated(pkg_ids, shared_ids);
        }
        Ok(())
    }
}

/// Concrete `PackageManager` implementation mirroring `packages_android.go:packageManager`.
pub struct AndroidPackageManager {
    shared: Arc<SharedPackageState>,
    watcher: FileWatcher,
}

impl AndroidPackageManager {
    pub fn new(
        options: PackageManagerOptions,
        packages_xml_path: PathBuf,
        packages_list_path: PathBuf,
    ) -> Self {
        Self {
            shared: Arc::new(SharedPackageState {
                callback: options.callback,
                logger: options.logger,
                packages_xml_path,
                packages_list_path,
                packages: ArcSwap::from_pointee(PackageTable::default()),
            }),
            watcher: FileWatcher::new(),
        }
    }

    /// Manually triggers a reload from `packages.xml` / `packages.list`.
    pub fn reload(&self) -> Result<()> {
        self.shared.update_packages()
    }
}

impl Drop for AndroidPackageManager {
    fn drop(&mut self) {
        let _ = self.close();
    }
}

impl PackageManager for AndroidPackageManager {
    fn start(&self) -> Result<()> {
        self.shared
            .update_packages()
            .map_err(|e| TunError::other(format!("read packages list: {e}")))?;

        let state = Arc::clone(&self.shared);
        if let Err(err) = self.watcher.start(
            &self.shared.packages_xml_path,
            &self.shared.packages_list_path,
            Arc::clone(&self.shared.logger),
            Arc::new(move || {
                if let Err(err) = state.update_packages() {
                    state.logger.error(&format!("update packages: {err}"));
                }
            }),
        ) {
            self.shared
                .logger
                .error(&format!("create watcher for packages list: {err}"));
        }
        Ok(())
    }

    fn close(&self) -> Result<()> {
        self.watcher.close()
    }

    fn id_by_package(&self, package_name: &str) -> Option<u32> {
        self.shared
            .packages
            .load()
            .id_by_package
            .get(package_name)
            .copied()
    }

    fn shared_id_by_package(&self, shared_package: &str) -> Option<u32> {
        self.shared
            .packages
            .load()
            .shared_by_package
            .get(shared_package)
            .copied()
    }

    fn package_by_id(&self, id: u32) -> Option<String> {
        self.shared
            .packages
            .load()
            .package_by_id
            .get(&id)
            .and_then(|names| names.first().cloned())
    }

    fn packages_by_id(&self, id: u32) -> Option<Vec<String>> {
        self.shared.packages.load().package_by_id.get(&id).cloned()
    }

    fn shared_package_by_id(&self, id: u32) -> Option<String> {
        self.shared.packages.load().shared_by_id.get(&id).cloned()
    }
}

/// Auto-detecting parser for `/data/system/packages.xml` (supports both Android Binary XML `ABX\0`
/// and UTF-8 text XML, matching `packages_android.go:updatePackages` 1:1).
pub fn parse_packages_xml(data: &[u8]) -> Result<PackageTable> {
    if data.len() >= 4 && data[..4] == ABX_MAGIC_V0 {
        return parse_packages_abx(data);
    }
    let text = std::str::from_utf8(data)
        .map_err(|e| TunError::invalid(format!("invalid UTF-8 in packages.xml: {e}")))?;
    parse_packages_text_xml(text)
}

/// Parses `/data/system/packages.list` plain-text lines:
/// `<pkgName> <userId> <debuggable> <dataDir> <seinfo> <gids...>`
pub fn parse_packages_list(text: &str) -> Result<PackageTable> {
    let mut table = PackageTable::default();
    for (line_idx, raw_line) in text.lines().enumerate() {
        let line = raw_line.trim();
        if line.is_empty() || line.starts_with('#') {
            continue;
        }
        let mut cols = line.split_whitespace();
        let Some(pkg_name) = cols.next() else {
            continue;
        };
        let Some(uid_str) = cols.next() else {
            return Err(TunError::invalid(format!(
                "missing userId on packages.list line {}",
                line_idx + 1
            )));
        };
        let uid = parse_uid_str(uid_str)?;
        if uid == 0 && pkg_name.is_empty() {
            continue;
        }
        table.id_by_package.insert(pkg_name.to_string(), uid);
        table
            .package_by_id
            .entry(uid)
            .or_default()
            .push(pkg_name.to_string());
    }
    Ok(table)
}

fn record_xml_start_element(
    table: &mut PackageTable,
    local_tag: &str,
    attrs: &[(String, String)],
) -> Result<()> {
    match local_tag {
        "package" => {
            let mut name = String::new();
            let mut user_id: u32 = 0;
            for (k, v) in attrs {
                match k.as_str() {
                    "name" => name.clone_from(v),
                    "userId" | "sharedUserId" => {
                        user_id = parse_uid_str(v)?;
                    }
                    _ => {}
                }
            }
            if user_id == 0 && name.is_empty() {
                return Ok(());
            }
            table.id_by_package.insert(name.clone(), user_id);
            table.package_by_id.entry(user_id).or_default().push(name);
        }
        "shared-user" => {
            let mut name = String::new();
            let mut user_id: u32 = 0;
            for (k, v) in attrs {
                match k.as_str() {
                    "name" => name.clone_from(v),
                    "userId" => {
                        user_id = parse_uid_str(v)?;
                    }
                    _ => {}
                }
            }
            if user_id == 0 && name.is_empty() {
                return Ok(());
            }
            table.shared_by_package.insert(name.clone(), user_id);
            table.shared_by_id.insert(user_id, name);
        }
        _ => {}
    }
    Ok(())
}

fn parse_uid_str(val: &str) -> Result<u32> {
    let trimmed = val.trim();
    if let Some(hex_part) = trimmed
        .strip_prefix("0x")
        .or_else(|| trimmed.strip_prefix("0X"))
    {
        u32::from_str_radix(hex_part, 16)
            .map_err(|e| TunError::invalid(format!("invalid hex userId '{trimmed}': {e}")))
    } else {
        trimmed
            .parse::<u32>()
            .map_err(|e| TunError::invalid(format!("invalid userId '{trimmed}': {e}")))
    }
}

fn xml_local_name(qname: &str) -> &str {
    match qname.rsplit_once(':') {
        Some((_, local)) => local,
        None => qname,
    }
}

/// Pure-Rust text XML parser for Android `packages.xml`.
pub fn parse_packages_text_xml(xml: &str) -> Result<PackageTable> {
    let mut table = PackageTable::default();
    let input = xml.strip_prefix('\u{FEFF}').unwrap_or(xml);
    let bytes = input.as_bytes();
    let len = bytes.len();
    let mut pos = 0usize;

    while pos < len {
        let Some(rel_lt) = input[pos..].find('<') else {
            break;
        };
        pos += rel_lt;
        if pos + 1 >= len {
            return Err(TunError::invalid("unexpected '<' at end of XML"));
        }

        let rest = &input[pos..];
        if let Some(after_comment) = rest.strip_prefix("<!--") {
            let end = after_comment
                .find("-->")
                .ok_or_else(|| TunError::invalid("unterminated XML comment"))?;
            pos += 4 + end + 3;
            continue;
        }
        if let Some(after_cdata) = rest.strip_prefix("<![CDATA[") {
            let end = after_cdata
                .find("]]>")
                .ok_or_else(|| TunError::invalid("unterminated CDATA section"))?;
            pos += 9 + end + 3;
            continue;
        }
        if let Some(after_pi) = rest.strip_prefix("<?") {
            let end = after_pi
                .find("?>")
                .ok_or_else(|| TunError::invalid("unterminated XML processing instruction"))?;
            pos += 2 + end + 2;
            continue;
        }
        if rest.starts_with("<!") {
            pos += 2;
            let mut depth = 1usize;
            let mut quote: Option<u8> = None;
            while pos < len && depth > 0 {
                let b = bytes[pos];
                if let Some(q) = quote {
                    if b == q {
                        quote = None;
                    }
                } else if b == b'"' || b == b'\'' {
                    quote = Some(b);
                } else if b == b'<' {
                    depth += 1;
                } else if b == b'>' {
                    depth -= 1;
                }
                pos += 1;
            }
            if depth != 0 {
                return Err(TunError::invalid("unterminated XML declaration"));
            }
            continue;
        }
        if let Some(after_end) = rest.strip_prefix("</") {
            let end = after_end
                .find('>')
                .ok_or_else(|| TunError::invalid("unterminated XML closing tag"))?;
            pos += 2 + end + 1;
            continue;
        }

        // Start element `<tag ...>` or `<tag .../>`
        pos += 1; // skip `<`
        while pos < len && bytes[pos].is_ascii_whitespace() {
            pos += 1;
        }
        let tag_start = pos;
        while pos < len
            && !bytes[pos].is_ascii_whitespace()
            && bytes[pos] != b'/'
            && bytes[pos] != b'>'
            && bytes[pos] != b'='
        {
            pos += 1;
        }
        if pos == tag_start {
            return Err(TunError::invalid("empty XML element name"));
        }
        let local_tag = xml_local_name(&input[tag_start..pos]);
        let interested = local_tag == "package" || local_tag == "shared-user";
        let mut attrs: Vec<(String, String)> = Vec::new();

        loop {
            while pos < len && bytes[pos].is_ascii_whitespace() {
                pos += 1;
            }
            if pos >= len {
                return Err(TunError::invalid("unterminated XML start tag"));
            }
            if bytes[pos] == b'>' {
                pos += 1;
                break;
            }
            if bytes[pos] == b'/' {
                pos += 1;
                if pos >= len || bytes[pos] != b'>' {
                    return Err(TunError::invalid("expected '>' after '/' in XML tag"));
                }
                pos += 1;
                break;
            }

            let attr_start = pos;
            while pos < len
                && !bytes[pos].is_ascii_whitespace()
                && bytes[pos] != b'='
                && bytes[pos] != b'>'
                && bytes[pos] != b'/'
            {
                pos += 1;
            }
            if pos == attr_start {
                return Err(TunError::invalid("invalid attribute name in XML tag"));
            }
            let attr_name = xml_local_name(&input[attr_start..pos]);

            while pos < len && bytes[pos].is_ascii_whitespace() {
                pos += 1;
            }
            if pos >= len || bytes[pos] != b'=' {
                return Err(TunError::invalid(format!(
                    "expected '=' after attribute '{attr_name}'"
                )));
            }
            pos += 1;
            while pos < len && bytes[pos].is_ascii_whitespace() {
                pos += 1;
            }
            if pos >= len || (bytes[pos] != b'"' && bytes[pos] != b'\'') {
                return Err(TunError::invalid(format!(
                    "expected quoted value for attribute '{attr_name}'"
                )));
            }
            let quote = bytes[pos] as char;
            pos += 1;
            let val_end_rel = input[pos..]
                .find(quote)
                .ok_or_else(|| TunError::invalid("unterminated XML attribute value"))?;
            let raw_val = &input[pos..pos + val_end_rel];
            pos += val_end_rel + 1;

            if interested {
                attrs.push((attr_name.to_string(), unescape_xml_entities(raw_val)));
            }
        }

        if interested {
            record_xml_start_element(&mut table, local_tag, &attrs)?;
        }
    }

    Ok(table)
}

fn unescape_xml_entities(raw: &str) -> String {
    if !raw.contains('&') {
        return raw.to_string();
    }
    let mut out = String::with_capacity(raw.len());
    let mut rest = raw;
    while let Some(amp_idx) = rest.find('&') {
        out.push_str(&rest[..amp_idx]);
        let after_amp = &rest[amp_idx + 1..];
        if let Some(semi_idx) = after_amp.find(';') {
            let entity = &after_amp[..semi_idx];
            match entity {
                "amp" => out.push('&'),
                "lt" => out.push('<'),
                "gt" => out.push('>'),
                "quot" => out.push('"'),
                "apos" => out.push('\''),
                _ if entity.starts_with("#x") || entity.starts_with("#X") => {
                    if let Ok(code) = u32::from_str_radix(&entity[2..], 16) {
                        if let Some(ch) = char::from_u32(code) {
                            out.push(ch);
                        }
                    }
                }
                _ if entity.starts_with('#') => {
                    if let Ok(code) = entity[1..].parse::<u32>() {
                        if let Some(ch) = char::from_u32(code) {
                            out.push(ch);
                        }
                    }
                }
                _ => {
                    out.push('&');
                    out.push_str(entity);
                    out.push(';');
                }
            }
            rest = &after_amp[semi_idx + 1..];
        } else {
            out.push_str(&rest[amp_idx..]);
            return out;
        }
    }
    out.push_str(rest);
    out
}

/// Pure-Rust Android Binary XML v0 (`ABX\0`) parser mirroring `sing/common/abx/reader.go`.
pub fn parse_packages_abx(data: &[u8]) -> Result<PackageTable> {
    if data.len() < 4 || data[..4] != ABX_MAGIC_V0 {
        return Err(TunError::invalid("missing ABX\\0 magic header"));
    }
    let mut cursor = AbxCursor {
        buf: &data[4..],
        pos: 0,
        string_refs: Vec::new(),
    };
    let mut table = PackageTable::default();

    while let Some(event) = cursor.read_u8_opt() {
        let token_type = event & 0x0f;
        let event_type = event & 0xf0;

        match token_type {
            ABX_START_DOCUMENT => continue,
            ABX_END_DOCUMENT => break,
            ABX_START_TAG => {
                let tag_name = cursor.read_interned_utf()?;
                let attrs = cursor.read_attributes()?;
                let local_tag = xml_local_name(&tag_name);
                record_xml_start_element(&mut table, local_tag, &attrs)?;
            }
            ABX_END_TAG => {
                let _ = cursor.read_interned_utf()?;
            }
            ABX_TEXT
            | ABX_CDSECT
            | ABX_ENTITY_REF
            | ABX_IGNORABLE_WHITESPACE
            | ABX_PROCESSING_INSTRUCTION
            | ABX_COMMENT
            | ABX_DOCDECL => {
                cursor.skip_bytes_chunk()?;
            }
            ABX_ATTRIBUTE => {
                let _ = cursor.read_attribute_body(event_type)?;
            }
            _ => {
                return Err(TunError::invalid(format!(
                    "unknown ABX token type {token_type} (event_type {event_type:#x})"
                )));
            }
        }
    }

    Ok(table)
}

struct AbxCursor<'a> {
    buf: &'a [u8],
    pos: usize,
    string_refs: Vec<String>,
}

impl<'a> AbxCursor<'a> {
    fn read_u8_opt(&mut self) -> Option<u8> {
        if self.pos >= self.buf.len() {
            None
        } else {
            let b = self.buf[self.pos];
            self.pos += 1;
            Some(b)
        }
    }

    fn peek_u8(&self) -> Option<u8> {
        self.buf.get(self.pos).copied()
    }

    fn read_exact(&mut self, n: usize) -> Result<&'a [u8]> {
        if self.buf.len().saturating_sub(self.pos) < n {
            return Err(TunError::invalid("unexpected EOF in ABX stream"));
        }
        let slice = &self.buf[self.pos..self.pos + n];
        self.pos += n;
        Ok(slice)
    }

    fn read_u16_be(&mut self) -> Result<u16> {
        let b = self.read_exact(2)?;
        Ok(u16::from_be_bytes([b[0], b[1]]))
    }

    fn read_i32_be(&mut self) -> Result<i32> {
        let b = self.read_exact(4)?;
        Ok(i32::from_be_bytes([b[0], b[1], b[2], b[3]]))
    }

    fn read_i64_be(&mut self) -> Result<i64> {
        let b = self.read_exact(8)?;
        Ok(i64::from_be_bytes([
            b[0], b[1], b[2], b[3], b[4], b[5], b[6], b[7],
        ]))
    }

    fn read_bytes_chunk(&mut self) -> Result<&'a [u8]> {
        let len = self.read_u16_be()? as usize;
        self.read_exact(len)
    }

    fn skip_bytes_chunk(&mut self) -> Result<()> {
        let _ = self.read_bytes_chunk()?;
        Ok(())
    }

    fn read_utf(&mut self) -> Result<String> {
        let raw = self.read_bytes_chunk()?;
        Ok(String::from_utf8_lossy(raw).into_owned())
    }

    fn read_interned_utf(&mut self) -> Result<String> {
        let idx = self.read_u16_be()?;
        if idx == ABX_MAX_UNSIGNED_SHORT {
            let s = self.read_utf()?;
            if self.string_refs.len() < ABX_MAX_UNSIGNED_SHORT as usize {
                self.string_refs.push(s.clone());
            }
            Ok(s)
        } else {
            self.string_refs.get(idx as usize).cloned().ok_or_else(|| {
                TunError::invalid(format!(
                    "invalid ABX interned string ref {idx} (table len {})",
                    self.string_refs.len()
                ))
            })
        }
    }

    fn read_attributes(&mut self) -> Result<Vec<(String, String)>> {
        let mut attrs = Vec::new();
        while let Some(next_event) = self.peek_u8() {
            if (next_event & 0x0f) != ABX_ATTRIBUTE {
                break;
            }
            self.pos += 1;
            attrs.push(self.read_attribute_body(next_event & 0xf0)?);
        }
        Ok(attrs)
    }

    fn read_attribute_body(&mut self, event_type: u8) -> Result<(String, String)> {
        let raw_name = self.read_interned_utf()?;
        let name = xml_local_name(&raw_name).to_string();
        let value = match event_type {
            ABX_TYPE_NULL => String::new(),
            ABX_TYPE_BOOLEAN_TRUE => "true".to_string(),
            ABX_TYPE_BOOLEAN_FALSE => "false".to_string(),
            ABX_TYPE_STRING => self.read_utf()?,
            ABX_TYPE_STRING_INTERNED => self.read_interned_utf()?,
            ABX_TYPE_BYTES_HEX => hex_encode(self.read_bytes_chunk()?),
            ABX_TYPE_BYTES_BASE64 => base64_encode(self.read_bytes_chunk()?),
            ABX_TYPE_INT => self.read_i32_be()?.to_string(),
            ABX_TYPE_INT_HEX => {
                let v = self.read_i32_be()? as u32;
                format!("0x{v:x}")
            }
            ABX_TYPE_LONG => self.read_i64_be()?.to_string(),
            ABX_TYPE_LONG_HEX => {
                let v = self.read_i64_be()? as u64;
                format!("0x{v:x}")
            }
            ABX_TYPE_FLOAT => f32::from_bits(self.read_i32_be()? as u32).to_string(),
            ABX_TYPE_DOUBLE => f64::from_bits(self.read_i64_be()? as u64).to_string(),
            _ => {
                return Err(TunError::invalid(format!(
                    "unexpected ABX attribute type {event_type:#x}"
                )));
            }
        };
        Ok((name, value))
    }
}

fn hex_encode(bytes: &[u8]) -> String {
    const HEX: &[u8; 16] = b"0123456789abcdef";
    let mut out = String::with_capacity(bytes.len() * 2);
    for &b in bytes {
        out.push(HEX[(b >> 4) as usize] as char);
        out.push(HEX[(b & 0x0f) as usize] as char);
    }
    out
}

fn base64_encode(bytes: &[u8]) -> String {
    const TABLE: &[u8; 64] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
    let mut out = String::with_capacity(bytes.len().div_ceil(3) * 4);
    let mut chunks = bytes.chunks_exact(3);
    for chunk in &mut chunks {
        let n = ((chunk[0] as u32) << 16) | ((chunk[1] as u32) << 8) | (chunk[2] as u32);
        out.push(TABLE[((n >> 18) & 0x3f) as usize] as char);
        out.push(TABLE[((n >> 12) & 0x3f) as usize] as char);
        out.push(TABLE[((n >> 6) & 0x3f) as usize] as char);
        out.push(TABLE[(n & 0x3f) as usize] as char);
    }
    let rem = chunks.remainder();
    if rem.len() == 1 {
        let n = (rem[0] as u32) << 16;
        out.push(TABLE[((n >> 18) & 0x3f) as usize] as char);
        out.push(TABLE[((n >> 12) & 0x3f) as usize] as char);
        out.push('=');
        out.push('=');
    } else if rem.len() == 2 {
        let n = ((rem[0] as u32) << 16) | ((rem[1] as u32) << 8);
        out.push(TABLE[((n >> 18) & 0x3f) as usize] as char);
        out.push(TABLE[((n >> 12) & 0x3f) as usize] as char);
        out.push(TABLE[((n >> 6) & 0x3f) as usize] as char);
        out.push('=');
    }
    out
}

#[cfg(any(target_os = "linux", target_os = "android"))]
use linux_fswatch::FileWatcher;

#[cfg(any(target_os = "linux", target_os = "android"))]
#[allow(unsafe_code)]
mod linux_fswatch {
    use std::ffi::CString;
    use std::os::unix::ffi::OsStrExt;
    use std::path::Path;
    use std::sync::Arc;
    use std::thread::{self, JoinHandle};

    use parking_lot::Mutex;
    use sing_tun_core::{Logger, Result};

    use crate::wakeup::{poll_with_wakeup, WakeupPipe};

    struct ActiveWatch {
        inotify_fd: libc::c_int,
        wakeup: Arc<WakeupPipe>,
        worker: JoinHandle<()>,
    }

    pub(super) struct FileWatcher {
        state: Mutex<Option<ActiveWatch>>,
    }

    impl FileWatcher {
        pub(super) fn new() -> Self {
            Self {
                state: Mutex::new(None),
            }
        }

        pub(super) fn start(
            &self,
            xml_path: &Path,
            list_path: &Path,
            logger: Arc<dyn Logger>,
            on_change: Arc<dyn Fn() + Send + Sync>,
        ) -> Result<()> {
            // SAFETY: `inotify_init1` with standard flags.
            let inotify_fd = unsafe { libc::inotify_init1(libc::IN_NONBLOCK | libc::IN_CLOEXEC) };
            if inotify_fd < 0 {
                return Err(std::io::Error::last_os_error().into());
            }

            let mask = libc::IN_MOVED_TO
                | libc::IN_CLOSE_WRITE
                | libc::IN_MODIFY
                | libc::IN_CREATE
                | libc::IN_DELETE_SELF
                | libc::IN_MOVE_SELF;

            let mut watched = false;
            for target in [xml_path.parent(), Some(xml_path), Some(list_path)]
                .into_iter()
                .flatten()
            {
                if let Ok(c_path) = CString::new(target.as_os_str().as_bytes()) {
                    // SAFETY: valid `inotify_fd` and NUL-terminated path.
                    let wd = unsafe { libc::inotify_add_watch(inotify_fd, c_path.as_ptr(), mask) };
                    if wd >= 0 {
                        watched = true;
                    }
                }
            }

            if !watched {
                let err = std::io::Error::last_os_error();
                // SAFETY: owned fd.
                unsafe {
                    libc::close(inotify_fd);
                }
                return Err(err.into());
            }

            let wakeup = match WakeupPipe::new() {
                Ok(p) => Arc::new(p),
                Err(err) => {
                    // SAFETY: owned fd.
                    unsafe {
                        libc::close(inotify_fd);
                    }
                    return Err(err.into());
                }
            };

            let thread_wakeup = Arc::clone(&wakeup);
            let worker = thread::Builder::new()
                .name("sing-tun-pkg-watcher".into())
                .spawn(move || {
                    let mut buf = [0u8; 4096];
                    loop {
                        match poll_with_wakeup(inotify_fd, thread_wakeup.read_fd()) {
                            Ok(false) => break,
                            Ok(true) => {
                                let mut saw_event = false;
                                loop {
                                    // SAFETY: `inotify_fd` remains open until after thread join.
                                    let n = unsafe {
                                        libc::read(inotify_fd, buf.as_mut_ptr().cast(), buf.len())
                                    };
                                    if n > 0 {
                                        saw_event = true;
                                        continue;
                                    }
                                    let err = std::io::Error::last_os_error();
                                    if err.kind() == std::io::ErrorKind::Interrupted {
                                        continue;
                                    }
                                    if err.kind() == std::io::ErrorKind::WouldBlock {
                                        break;
                                    }
                                    logger.error(&format!("read packages inotify: {err}"));
                                    return;
                                }
                                if saw_event {
                                    on_change();
                                }
                            }
                            Err(err) => {
                                logger.error(&format!("poll packages inotify: {err}"));
                                break;
                            }
                        }
                    }
                })
                .map_err(std::io::Error::other)?;

            *self.state.lock() = Some(ActiveWatch {
                inotify_fd,
                wakeup,
                worker,
            });
            Ok(())
        }

        pub(super) fn close(&self) -> Result<()> {
            if let Some(active) = self.state.lock().take() {
                active.wakeup.wake();
                if active.worker.thread().id() != thread::current().id() {
                    let _ = active.worker.join();
                }
                // SAFETY: worker exited; close owned `inotify_fd`.
                unsafe {
                    libc::close(active.inotify_fd);
                }
            }
            Ok(())
        }
    }
}

#[cfg(not(any(target_os = "linux", target_os = "android")))]
use noop_fswatch::FileWatcher;

#[cfg(not(any(target_os = "linux", target_os = "android")))]
mod noop_fswatch {
    use sing_tun_core::{Logger, Result};
    use std::path::Path;
    use std::sync::Arc;

    pub(super) struct FileWatcher;

    impl FileWatcher {
        pub(super) fn new() -> Self {
            Self
        }

        pub(super) fn start(
            &self,
            _xml_path: &Path,
            _list_path: &Path,
            _logger: Arc<dyn Logger>,
            _on_change: Arc<dyn Fn() + Send + Sync>,
        ) -> Result<()> {
            Ok(())
        }

        pub(super) fn close(&self) -> Result<()> {
            Ok(())
        }
    }
}
