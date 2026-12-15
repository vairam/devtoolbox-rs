use serde::{Deserialize, Serialize};
use std::{
    collections::{HashMap, HashSet},
    env, fs,
    path::{Component, Path, PathBuf},
    sync::{
        Mutex,
        atomic::{AtomicU64, Ordering},
    },
    time::UNIX_EPOCH,
};
use tauri::State;

static SCAN_ID: AtomicU64 = AtomicU64::new(1);

#[derive(Clone, Debug, Deserialize)]
#[serde(default)]
pub struct ScanOptions {
    pub user_temp: bool,
    pub system_temp: bool,
    pub prefetch: bool,
    pub browser_cache: bool,
    pub user_cache: bool,
    pub recycle_bin: bool,
}

impl Default for ScanOptions {
    fn default() -> Self {
        Self {
            user_temp: true,
            system_temp: true,
            prefetch: true,
            browser_cache: true,
            user_cache: true,
            recycle_bin: false,
        }
    }
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum CleanerCategory {
    UserTemp,
    SystemTemp,
    Prefetch,
    BrowserCache,
    #[cfg(target_os = "macos")]
    UserCache,
    RecycleBinMetadata,
}

#[derive(Clone, Debug, Serialize)]
pub struct CleanerItem {
    pub id: String,
    pub category: CleanerCategory,
    pub name: String,
    pub path: String,
    pub size_bytes: u64,
    pub modified_unix_ms: Option<u64>,
    pub status: String,
}

#[derive(Clone, Debug, Serialize)]
pub struct ScanFailure {
    pub category: CleanerCategory,
    pub path: String,
    pub message: String,
}

#[derive(Clone, Debug, Serialize)]
pub struct ScanResult {
    pub items: Vec<CleanerItem>,
    pub failures: Vec<ScanFailure>,
}

#[derive(Clone, Debug, Serialize)]
pub struct CleanFailure {
    pub id: String,
    pub message: String,
}

#[derive(Clone, Debug, Serialize)]
pub struct CleanResult {
    pub deleted_ids: Vec<String>,
    pub failures: Vec<CleanFailure>,
}

#[derive(Clone)]
struct ScannedFile {
    path: PathBuf,
    root: PathBuf,
    category: CleanerCategory,
}

#[derive(Default)]
pub struct CleanerState {
    scanned: Mutex<HashMap<String, ScannedFile>>,
}

#[derive(Clone)]
struct ApprovedRoot {
    category: CleanerCategory,
    path: PathBuf,
}

#[tauri::command]
pub fn scan_cleaner(options: ScanOptions, state: State<'_, CleanerState>) -> ScanResult {
    let mut result = ScanResult {
        items: Vec::new(),
        failures: Vec::new(),
    };
    let roots = approved_roots(&options, &mut result.failures);
    let mut scanned = HashMap::new();
    let mut seen_paths = HashSet::new();
    let scan_id = SCAN_ID.fetch_add(1, Ordering::Relaxed);

    for root in roots {
        if matches!(root.category, CleanerCategory::RecycleBinMetadata) {
            scan_recycle_metadata(&root, &mut result, &mut scanned, &mut seen_paths, scan_id);
        } else {
            scan_directory(
                &root,
                &root.path,
                &mut result,
                &mut scanned,
                &mut seen_paths,
                scan_id,
            );
        }
    }

    *state.scanned.lock().unwrap_or_else(|e| e.into_inner()) = scanned;
    result
}

#[tauri::command]
pub fn clean_selected(ids: Vec<String>, state: State<'_, CleanerState>) -> CleanResult {
    let mut scanned = state.scanned.lock().unwrap_or_else(|e| e.into_inner());
    let mut discovery_failures = Vec::new();
    let roots = approved_roots(
        &ScanOptions {
            user_temp: true,
            system_temp: true,
            prefetch: true,
            browser_cache: true,
            user_cache: true,
            recycle_bin: true,
        },
        &mut discovery_failures,
    );
    let mut result = CleanResult {
        deleted_ids: Vec::new(),
        failures: Vec::new(),
    };
    let mut seen_ids = HashSet::new();

    for id in ids {
        if !seen_ids.insert(id.clone()) {
            continue;
        }
        let Some(file) = scanned.get(&id).cloned() else {
            result.failures.push(CleanFailure {
                id,
                message: "Unknown or expired scan item ID".into(),
            });
            continue;
        };

        let root_is_approved = roots
            .iter()
            .any(|root| root.category == file.category && root.path == file.root);
        if !root_is_approved || !is_child_path(&file.root, &file.path) {
            result.failures.push(CleanFailure {
                id,
                message: "Scanned path is no longer within an approved cleaner root".into(),
            });
            continue;
        }

        match validate_scanned_file(&file.root, &file.path) {
            Ok(()) => match fs::remove_file(&file.path) {
                Ok(()) => {
                    scanned.remove(&id);
                    result.deleted_ids.push(id);
                }
                Err(error) => result.failures.push(CleanFailure {
                    id,
                    message: format!("Could not delete file (it may be locked): {error}"),
                }),
            },
            Err(message) => result.failures.push(CleanFailure { id, message }),
        }
    }
    result
}

fn approved_roots(options: &ScanOptions, failures: &mut Vec<ScanFailure>) -> Vec<ApprovedRoot> {
    let mut roots = Vec::new();

    if options.user_temp {
        add_root(&mut roots, CleanerCategory::UserTemp, Some(env::temp_dir()));
    }

    #[cfg(target_os = "windows")]
    {
        if options.system_temp {
            add_root(
                &mut roots,
                CleanerCategory::SystemTemp,
                env::var_os("WINDIR").map(|v| PathBuf::from(v).join("Temp")),
            );
        }
        if options.prefetch {
            add_root(
                &mut roots,
                CleanerCategory::Prefetch,
                env::var_os("WINDIR").map(|v| PathBuf::from(v).join("Prefetch")),
            );
        }
        if options.browser_cache {
            add_windows_browser_roots(&mut roots, failures);
        }
        if options.recycle_bin {
            add_root(
                &mut roots,
                CleanerCategory::RecycleBinMetadata,
                env::var_os("SystemDrive").map(|v| PathBuf::from(v).join("$Recycle.Bin")),
            );
        }
    }

    #[cfg(target_os = "macos")]
    {
        if options.system_temp {
            add_root(
                &mut roots,
                CleanerCategory::SystemTemp,
                Some(PathBuf::from("/private/tmp")),
            );
        }
        if options.user_cache {
            add_root(
                &mut roots,
                CleanerCategory::UserCache,
                env::var_os("HOME").map(|v| PathBuf::from(v).join("Library/Caches")),
            );
        }
        if options.browser_cache {
            add_macos_browser_roots(&mut roots, failures);
        }
    }

    #[cfg(not(any(target_os = "windows", target_os = "macos")))]
    {
        let _ = (
            options.system_temp,
            options.prefetch,
            options.browser_cache,
            options.user_cache,
            options.recycle_bin,
        );
    }

    roots
}

fn add_root(roots: &mut Vec<ApprovedRoot>, category: CleanerCategory, path: Option<PathBuf>) {
    if let Some(path) = path.filter(|path| path.is_absolute()) {
        roots.push(ApprovedRoot { category, path });
    }
}

#[cfg(target_os = "windows")]
fn add_windows_browser_roots(roots: &mut Vec<ApprovedRoot>, failures: &mut Vec<ScanFailure>) {
    let Some(local) = env::var_os("LOCALAPPDATA").map(PathBuf::from) else {
        return;
    };
    for base in [
        local.join("Google/Chrome/User Data"),
        local.join("Microsoft/Edge/User Data"),
    ] {
        for profile in immediate_directories(&base, failures) {
            for name in ["Cache", "Code Cache", "GPUCache"] {
                roots.push(ApprovedRoot {
                    category: CleanerCategory::BrowserCache,
                    path: profile.join(name),
                });
            }
        }
    }
    if let Some(roaming) = env::var_os("APPDATA").map(PathBuf::from) {
        let firefox_profiles = roaming.join("Mozilla/Firefox/Profiles");
        for profile in immediate_directories(&firefox_profiles, failures) {
            let Some(name) = profile.file_name() else {
                continue;
            };
            roots.push(ApprovedRoot {
                category: CleanerCategory::BrowserCache,
                path: local.join("Mozilla/Firefox/Profiles").join(name).join("cache2"),
            });
        }
    }
}

#[cfg(target_os = "macos")]
fn add_macos_browser_roots(roots: &mut Vec<ApprovedRoot>, failures: &mut Vec<ScanFailure>) {
    let Some(home) = env::var_os("HOME").map(PathBuf::from) else {
        return;
    };
    let caches = home.join("Library/Caches");
    for browser in ["Google/Chrome", "Microsoft Edge"] {
        let browser_root = caches.join(browser);
        for profile in immediate_directories(&browser_root, failures) {
            for name in ["Cache", "Code Cache", "GPUCache"] {
                roots.push(ApprovedRoot {
                    category: CleanerCategory::BrowserCache,
                    path: profile.join(name),
                });
            }
        }
    }
    let firefox_profiles = caches.join("Firefox/Profiles");
    for profile in immediate_directories(&firefox_profiles, failures) {
        roots.push(ApprovedRoot {
            category: CleanerCategory::BrowserCache,
            path: profile.join("cache2"),
        });
    }
    for path in [caches.join("com.apple.Safari")] {
        roots.push(ApprovedRoot {
            category: CleanerCategory::BrowserCache,
            path,
        });
    }
}

#[cfg(target_os = "windows")]
fn scan_recycle_metadata(
    root: &ApprovedRoot,
    result: &mut ScanResult,
    scanned: &mut HashMap<String, ScannedFile>,
    seen_paths: &mut HashSet<PathBuf>,
    scan_id: u64,
) {
    if !check_scan_directory(root, &root.path, result) {
        return;
    }
    let entries = match fs::read_dir(&root.path) {
        Ok(entries) => entries,
        Err(error) => {
            record_scan_failure(result, root, &root.path, error);
            return;
        }
    };
    for sid_entry in entries {
        let sid_path = match sid_entry {
            Ok(entry) => entry.path(),
            Err(error) => {
                record_scan_failure(result, root, &root.path, error);
                continue;
            }
        };
        if !is_real_directory(&sid_path) {
            continue;
        }
        let files = match fs::read_dir(&sid_path) {
            Ok(files) => files,
            Err(error) => {
                record_scan_failure(result, root, &sid_path, error);
                continue;
            }
        };
        for entry in files {
            let path = match entry {
                Ok(entry) => entry.path(),
                Err(error) => {
                    record_scan_failure(result, root, &sid_path, error);
                    continue;
                }
            };
            if path
                .file_name()
                .and_then(|n| n.to_str())
                .is_some_and(|n| n.starts_with("$I"))
            {
                add_scanned_file(root, &path, result, scanned, seen_paths, scan_id);
            }
        }
    }
}

#[cfg(not(any(target_os = "windows", target_os = "macos")))]
fn scan_recycle_metadata(
    _root: &ApprovedRoot,
    _result: &mut ScanResult,
    _scanned: &mut HashMap<String, ScannedFile>,
    _seen_paths: &mut HashSet<PathBuf>,
    _scan_id: u64,
) {
}

fn scan_directory(
    root: &ApprovedRoot,
    directory: &Path,
    result: &mut ScanResult,
    scanned: &mut HashMap<String, ScannedFile>,
    seen_paths: &mut HashSet<PathBuf>,
    scan_id: u64,
) {
    if !check_scan_directory(root, directory, result) {
        return;
    }
    let entries = match fs::read_dir(directory) {
        Ok(entries) => entries,
        Err(error) => {
            record_scan_failure(result, root, directory, error);
            return;
        }
    };
    for entry in entries {
        let path = match entry {
            Ok(entry) => entry.path(),
            Err(error) => {
                record_scan_failure(result, root, directory, error);
                continue;
            }
        };
        let metadata = match fs::symlink_metadata(&path) {
            Ok(metadata) => metadata,
            Err(error) => {
                record_scan_failure(result, root, &path, error);
                continue;
            }
        };
        if metadata.file_type().is_symlink() {
            continue;
        }
        if metadata.is_dir() {
            scan_directory(root, &path, result, scanned, seen_paths, scan_id);
        } else if metadata.is_file() {
            add_scanned_file(root, &path, result, scanned, seen_paths, scan_id);
        }
    }
}

fn add_scanned_file(
    root: &ApprovedRoot,
    path: &Path,
    result: &mut ScanResult,
    scanned: &mut HashMap<String, ScannedFile>,
    seen_paths: &mut HashSet<PathBuf>,
    scan_id: u64,
) {
    if !is_child_path(&root.path, path) || !seen_paths.insert(path.to_path_buf()) {
        return;
    }
    let metadata = match fs::symlink_metadata(path) {
        Ok(metadata) if metadata.is_file() && !metadata.file_type().is_symlink() => metadata,
        Ok(_) => return,
        Err(error) => {
            record_scan_failure(result, root, path, error);
            return;
        }
    };
    let id = format!("{scan_id}-{}", result.items.len());
    let modified_unix_ms = metadata
        .modified()
        .ok()
        .and_then(|time| time.duration_since(UNIX_EPOCH).ok())
        .and_then(|duration| u64::try_from(duration.as_millis()).ok());
    let status = if fs::OpenOptions::new().read(true).open(path).is_ok() {
        "ready"
    } else {
        "locked_or_inaccessible"
    };
    result.items.push(CleanerItem {
        id: id.clone(),
        category: root.category.clone(),
        name: path
            .file_name()
            .unwrap_or_default()
            .to_string_lossy()
            .into_owned(),
        path: path.to_string_lossy().into_owned(),
        size_bytes: metadata.len(),
        modified_unix_ms,
        status: status.into(),
    });
    scanned.insert(
        id,
        ScannedFile {
            path: path.to_path_buf(),
            root: root.path.clone(),
            category: root.category.clone(),
        },
    );
}

fn record_scan_failure(
    result: &mut ScanResult,
    root: &ApprovedRoot,
    path: &Path,
    error: std::io::Error,
) {
    if error.kind() == std::io::ErrorKind::NotFound {
        return;
    }
    result.failures.push(ScanFailure {
        category: root.category.clone(),
        path: path.to_string_lossy().into_owned(),
        message: error.to_string(),
    });
}

fn immediate_directories(path: &Path, failures: &mut Vec<ScanFailure>) -> Vec<PathBuf> {
    let category = CleanerCategory::BrowserCache;
    match fs::symlink_metadata(path) {
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => return Vec::new(),
        Err(error) => {
            failures.push(ScanFailure {
                category,
                path: path.to_string_lossy().into_owned(),
                message: error.to_string(),
            });
            return Vec::new();
        }
        Ok(metadata) if !metadata.is_dir() || metadata.file_type().is_symlink() => {
            return Vec::new();
        }
        Ok(_) if !is_real_directory(path) => {
            failures.push(ScanFailure {
                category,
                path: path.to_string_lossy().into_owned(),
                message: "Refusing to inspect a path containing a symbolic link".into(),
            });
            return Vec::new();
        }
        Ok(_) => {}
    }

    let entries = match fs::read_dir(path) {
        Ok(entries) => entries,
        Err(error) => {
            failures.push(ScanFailure {
                category,
                path: path.to_string_lossy().into_owned(),
                message: error.to_string(),
            });
            return Vec::new();
        }
    };
    let mut directories = Vec::new();
    for entry in entries {
        match entry {
            Ok(entry) => {
                let child = entry.path();
                match fs::symlink_metadata(&child) {
                    Ok(metadata) if metadata.is_dir() && !metadata.file_type().is_symlink() => {
                        directories.push(child)
                    }
                    Ok(_) => {}
                    Err(error) if error.kind() == std::io::ErrorKind::NotFound => {}
                    Err(error) => failures.push(ScanFailure {
                        category: category.clone(),
                        path: child.to_string_lossy().into_owned(),
                        message: error.to_string(),
                    }),
                }
            }
            Err(error) => failures.push(ScanFailure {
                category: category.clone(),
                path: path.to_string_lossy().into_owned(),
                message: error.to_string(),
            }),
        }
    }
    directories
}

fn is_real_directory(path: &Path) -> bool {
    if !path.is_absolute() {
        return false;
    }
    let mut current = PathBuf::new();
    for component in path.components() {
        current.push(component.as_os_str());
        if matches!(component, Component::RootDir | Component::Normal(_)) {
            let Ok(metadata) = fs::symlink_metadata(&current) else {
                return false;
            };
            if !metadata.is_dir() || metadata.file_type().is_symlink() {
                return false;
            }
        }
    }
    true
}

fn check_scan_directory(root: &ApprovedRoot, path: &Path, result: &mut ScanResult) -> bool {
    match fs::symlink_metadata(path) {
        Ok(metadata) if metadata.is_dir() && !metadata.file_type().is_symlink() => {
            if is_real_directory(path) {
                true
            } else {
                result.failures.push(ScanFailure {
                    category: root.category.clone(),
                    path: path.to_string_lossy().into_owned(),
                    message: "Refusing to traverse a path containing a symbolic link".into(),
                });
                false
            }
        }
        Ok(_) => false,
        Err(error) => {
            record_scan_failure(result, root, path, error);
            false
        }
    }
}

fn is_child_path(root: &Path, path: &Path) -> bool {
    let Ok(relative) = path.strip_prefix(root) else {
        return false;
    };
    !relative.as_os_str().is_empty()
        && relative
            .components()
            .all(|component| matches!(component, Component::Normal(_)))
}

fn validate_scanned_file(root: &Path, path: &Path) -> Result<(), String> {
    if !is_child_path(root, path) {
        return Err("File is outside its approved root".into());
    }
    if !is_real_directory(root) {
        return Err("Approved root is missing or is a symbolic link".into());
    }
    let relative = path
        .strip_prefix(root)
        .map_err(|_| "File is outside its approved root".to_string())?;
    let mut current = root.to_path_buf();
    let components: Vec<_> = relative.components().collect();
    for (index, component) in components.iter().enumerate() {
        let Component::Normal(name) = component else {
            return Err("Invalid path component".into());
        };
        current.push(name);
        let metadata = fs::symlink_metadata(&current)
            .map_err(|error| format!("Could not revalidate scanned path: {error}"))?;
        if metadata.file_type().is_symlink() {
            return Err("Refusing to delete through a symbolic link".into());
        }
        if index + 1 == components.len() {
            if !metadata.is_file() {
                return Err("Scanned item is no longer a regular file".into());
            }
        } else if !metadata.is_dir() {
            return Err("Scanned path parent is no longer a directory".into());
        }
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn containment_requires_a_descendant_without_parent_components() {
        let root = Path::new("C:\\Users\\sample\\AppData\\Local\\Temp");
        assert!(is_child_path(root, &root.join("cache.bin")));
        assert!(!is_child_path(root, root));
        assert!(!is_child_path(root, &root.join("..\\outside.bin")));
        assert!(!is_child_path(
            root,
            Path::new("C:\\Windows\\important.dll")
        ));
    }

    #[test]
    fn unsupported_platforms_do_not_add_windows_roots() {
        #[cfg(not(target_os = "windows"))]
        {
            let roots = approved_roots(&ScanOptions::default(), &mut Vec::new());
            assert!(!roots.iter().any(|root| matches!(
                root.category,
                CleanerCategory::SystemTemp
                    | CleanerCategory::Prefetch
                    | CleanerCategory::RecycleBinMetadata
            )));
        }
    }
}
