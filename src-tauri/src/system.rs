//! Changes to the user's Windows or macOS session: PAC address, CA trust, environment variables.
//! Every change remembers what it replaced and can be undone by `cleanup`.
//! On other systems these are no-ops, so the app and its tests also run on a dev machine.

pub use imp::*;

/// A desktop AI app whose helper programs ignore the system proxy and only read `HTTPS_PROXY`.
#[derive(serde::Serialize)]
pub struct AiApp {
    name: &'static str,
    /// `closed`, `protected`, or `unprotected` when it runs without our proxy variable.
    state: &'static str,
}

#[cfg(windows)]
mod imp {
    use crate::{
        ca::{self, CA_NAME},
        data_dir,
        state::{is_our_pac, pac_url, port},
        system::AiApp,
    };
    use std::{
        fs, io,
        os::windows::process::CommandExt,
        path::{Path, PathBuf},
        process::{Child, Command, Stdio},
        ptr,
    };
    use windows_sys::Wdk::System::Threading::{NtQueryInformationProcess, ProcessBasicInformation};
    use windows_sys::Win32::{
        Foundation::{CloseHandle, HANDLE, LocalFree},
        Networking::WinInet::{INTERNET_OPTION_REFRESH, INTERNET_OPTION_SETTINGS_CHANGED, InternetSetOptionW},
        Security::{
            Authorization::{ConvertStringSecurityDescriptorToSecurityDescriptorW, SDDL_REVISION_1},
            DACL_SECURITY_INFORMATION, SetKernelObjectSecurity,
        },
        Storage::Packaging::Appx::{GetPackagePathByFullName, GetPackagesByPackageFamily},
        System::{
            Diagnostics::Debug::ReadProcessMemory,
            ProcessStatus::K32EnumProcesses,
            Threading::{
                GetCurrentProcess, OpenProcess, PROCESS_QUERY_LIMITED_INFORMATION, PROCESS_VM_READ,
                QueryFullProcessImageNameW,
            },
        },
        UI::WindowsAndMessaging::{HWND_BROADCAST, SMTO_ABORTIFHUNG, SendMessageTimeoutW, WM_SETTINGCHANGE},
    };
    use winreg::{RegKey, enums::HKEY_CURRENT_USER};

    const INTERNET: &str = r"Software\Microsoft\Windows\CurrentVersion\Internet Settings";
    const USER_ROOTS: &str = r"Software\Microsoft\SystemCertificates\Root\Certificates";
    /// Values we replaced, named `Prev<value name>`.
    const BACKUP: &str = r"Software\GhostPrompt";
    const PAC: &str = "AutoConfigURL";
    const NODE: (&str, &str) = ("NODE_EXTRA_CA_CERTS", "node-extra.pem");
    const PYTHON: (&str, &str) = ("REQUESTS_CA_BUNDLE", "requests-bundle.pem");
    const CREATE_NO_WINDOW: u32 = 0x0800_0000;

    fn key(path: &str) -> io::Result<RegKey> {
        RegKey::predef(HKEY_CURRENT_USER).create_subkey(path).map(|(key, _)| key)
    }

    /// Writes our value, first saving a foreign one. Returns the foreign value.
    fn replace(path: &str, name: &str, value: &str, ours: impl Fn(&str) -> bool) -> io::Result<Option<String>> {
        let (target, backup) = (key(path)?, key(BACKUP)?);
        let saved = format!("Prev{name}");
        if let Ok(old) = target.get_value::<String, _>(name)
            && !ours(&old)
        {
            backup.set_value(&saved, &old)?;
        }
        target.set_value(name, &value)?;
        Ok(backup.get_value(&saved).ok())
    }

    /// Puts the saved value back, or removes ours. A value someone else set since is left alone.
    fn restore(path: &str, name: &str, ours: impl Fn(&str) -> bool) -> io::Result<()> {
        let (target, backup) = (key(path)?, key(BACKUP)?);
        let saved = format!("Prev{name}");
        if target.get_value::<String, _>(name).is_ok_and(|v| ours(&v)) {
            match backup.get_value::<String, _>(&saved) {
                Ok(old) => target.set_value(name, &old)?,
                Err(_) => target.delete_value(name)?,
            }
        }
        let _ = backup.delete_value(&saved);
        Ok(())
    }

    pub fn set_pac(on: bool) -> Result<(), String> {
        let result = if on {
            replace(INTERNET, PAC, &pac_url(), is_our_pac).map(drop)
        } else {
            restore(INTERNET, PAC, is_our_pac)
        };
        // SAFETY: these two options take no buffer.
        unsafe {
            InternetSetOptionW(ptr::null(), INTERNET_OPTION_SETTINGS_CHANGED, ptr::null(), 0);
            InternetSetOptionW(ptr::null(), INTERNET_OPTION_REFRESH, ptr::null(), 0);
        }
        result.map_err(|e| format!("Could not change the Windows proxy setting: {e}"))
    }

    /// True if exactly this certificate, not an older one of the same name, is trusted.
    pub fn is_trusted(_dir: &Path, cert_pem: &str) -> bool {
        let der = ca::der(cert_pem);
        let Ok(roots) = RegKey::predef(HKEY_CURRENT_USER).open_subkey(USER_ROOTS) else { return false };
        !der.is_empty()
            && roots.enum_keys().flatten().any(|thumbprint| {
                roots
                    .open_subkey(thumbprint)
                    .and_then(|k| k.get_raw_value("Blob"))
                    .is_ok_and(|blob| blob.bytes.windows(der.len()).any(|w| w == der))
            })
    }

    /// Their agents are separate Go, Rust or Node.js programs that send the prompts themselves.
    /// The second value is the package family of the Store (MSIX) version.
    const OWN_CONNECTION: [(&str, Option<&str>); 3] = [
        ("Antigravity", None),
        ("ChatGPT", Some("OpenAI.Codex_2p2nqsd0c76g0")),
        ("Claude", Some("Claude_pzs8sxrjxfjjc")),
    ];

    pub fn ai_apps() -> Vec<AiApp> {
        let (running, proxy) = (processes(), format!("HTTPS_PROXY={}", proxy_url()));
        OWN_CONNECTION
            .into_iter()
            .filter_map(|(name, family)| Some((name, installed(name, family)?)))
            .map(|(name, exe)| {
                let own: Vec<u32> =
                    running.iter().filter(|(_, path)| is_part_of(path, &exe)).map(|(pid, _)| *pid).collect();
                let ours = |pid: &u32| environment(*pid).is_some_and(|e| has(&e, &proxy));
                let state = match own.is_empty() {
                    true => "closed",
                    false if own.iter().any(ours) => "protected",
                    false => "unprotected",
                };
                AiApp { name, state }
            })
            .collect()
    }

    pub fn open_app(name: &str) -> Result<(), String> {
        let app = ai_apps().into_iter().find(|a| a.name == name).ok_or("This app is not installed.")?;
        if app.state != "closed" {
            return Err(format!(
                "{name} is still running. Quit it completely, also in the tray, then open it from here."
            ));
        }
        let family = OWN_CONNECTION.iter().find(|(n, _)| *n == name).and_then(|(_, family)| *family);
        let exe = installed(name, family).ok_or("This app is not installed.")?;
        start(&exe).map(drop).map_err(|e| format!("Windows could not open {name}: {e}"))
    }

    /// Only this app gets the variables. Set for the user, they would leave every terminal without
    /// internet after GhostPrompt quits.
    fn start(exe: &Path) -> io::Result<Child> {
        let certs = data_dir().join("certs");
        Command::new(exe)
            .current_dir(exe.parent().unwrap_or(exe))
            .env("HTTPS_PROXY", proxy_url())
            .env("NO_PROXY", "localhost,127.0.0.1,::1")
            .env("NODE_USE_ENV_PROXY", "1")
            .env(NODE.0, certs.join(NODE.1))
            .env("CODEX_CA_CERTIFICATE", certs.join("ca.crt"))
            .stdin(Stdio::null())
            .stdout(Stdio::null())
            .stderr(Stdio::null())
            .spawn()
    }

    fn proxy_url() -> String {
        format!("http://127.0.0.1:{}", port())
    }

    /// The program of an installed app, from the Store version or the list of installed apps.
    fn installed(name: &str, family: Option<&str>) -> Option<PathBuf> {
        family.and_then(packaged).or_else(|| {
            let list = RegKey::predef(HKEY_CURRENT_USER)
                .open_subkey(r"Software\Microsoft\Windows\CurrentVersion\Uninstall")
                .ok()?;
            list.enum_keys().flatten().filter_map(|id| list.open_subkey(id).ok()).find_map(|app| {
                let text = |value| app.get_value::<String, _>(value).unwrap_or_default();
                is_name_of(&text("DisplayName"), name)
                    .then(|| program(name, &text("DisplayIcon"), &text("InstallLocation")))
                    .flatten()
                    .filter(|exe| exe.exists())
            })
        })
    }

    /// `Claude 1.2` and `Antigravity (User)`, but not `Claude Code`.
    fn is_name_of(shown: &str, name: &str) -> bool {
        shown.strip_prefix(name).is_some_and(|rest| {
            rest.is_empty()
                || rest.strip_prefix(' ').is_some_and(|r| r.starts_with(|c: char| c == '(' || c.is_ascii_digit()))
        })
    }

    /// Installers record the program as the icon (`C:\X\App.exe,0`) or only its folder.
    fn program(name: &str, icon: &str, folder: &str) -> Option<PathBuf> {
        let file = format!("{name}.exe");
        let icon = Path::new(icon.rsplit_once(',').map_or(icon, |(path, _)| path).trim_matches('"'));
        if icon.file_name().is_some_and(|f| f.eq_ignore_ascii_case(&file)) {
            return Some(icon.into());
        }
        (!folder.is_empty()).then(|| Path::new(folder.trim_matches('"')).join(file))
    }

    fn packaged(family: &str) -> Option<PathBuf> {
        let family: Vec<u16> = family.encode_utf16().chain([0]).collect();
        let (mut count, mut size) = (0, 0);
        // SAFETY: the first call only asks for sizes; the second writes into buffers of those sizes,
        // which outlive every use of the pointers in `names`.
        let folder = unsafe {
            GetPackagesByPackageFamily(family.as_ptr(), &mut count, ptr::null_mut(), &mut size, ptr::null_mut());
            if count == 0 {
                return None;
            }
            let (mut names, mut text) = (vec![ptr::null_mut(); count as usize], vec![0u16; size as usize]);
            if GetPackagesByPackageFamily(family.as_ptr(), &mut count, names.as_mut_ptr(), &mut size, text.as_mut_ptr())
                != 0
            {
                return None;
            }
            let (mut path, mut length) = ([0u16; 1024], 1024);
            if GetPackagePathByFullName(names[0], &mut length, path.as_mut_ptr()) != 0 {
                return None;
            }
            PathBuf::from(String::from_utf16_lossy(&path[..(length as usize).saturating_sub(1)]))
        };
        let program = main_program(&fs::read_to_string(folder.join("AppxManifest.xml")).ok()?)?;
        Some(folder.join(program))
    }

    /// A package lists its main application first.
    fn main_program(manifest: &str) -> Option<String> {
        let tag = regex::Regex::new(r#"<Application\s[^>]*?\bExecutable="([^"]+)""#).unwrap();
        tag.captures(manifest).map(|found| found[1].to_owned())
    }

    /// Same file name in the same folder or below it: some apps start a copy in a version folder.
    fn is_part_of(process: &str, exe: &Path) -> bool {
        let lower = |s: &str| s.to_lowercase();
        let (Some(folder), Some(file)) = (exe.parent(), exe.file_name()) else { return false };
        lower(process).starts_with(&format!(r"{}\", lower(&folder.to_string_lossy())))
            && lower(process).ends_with(&format!(r"\{}", lower(&file.to_string_lossy())))
    }

    struct Process(HANDLE);

    impl Process {
        fn open(pid: u32, access: u32) -> Option<Self> {
            // SAFETY: plain call; a failure gives null.
            let handle = unsafe { OpenProcess(access, 0, pid) };
            (!handle.is_null()).then_some(Self(handle))
        }

        fn read(&self, at: usize, length: usize) -> Option<Vec<u8>> {
            let mut data = vec![0u8; length];
            // SAFETY: writes at most `length` bytes into `data`; a bad address makes the call fail.
            let done =
                unsafe { ReadProcessMemory(self.0, at as *const _, data.as_mut_ptr().cast(), length, ptr::null_mut()) };
            (done != 0).then_some(data)
        }

        fn word(&self, at: usize) -> Option<usize> {
            Some(usize::from_ne_bytes(self.read(at, size_of::<usize>())?.try_into().ok()?))
        }
    }

    impl Drop for Process {
        fn drop(&mut self) {
            // SAFETY: opened by `open` and closed once.
            unsafe { CloseHandle(self.0) };
        }
    }

    /// Process ids with the full path of their program, as far as this user may see them.
    fn processes() -> Vec<(u32, String)> {
        let (mut pids, mut used) = (vec![0u32; 8192], 0);
        // SAFETY: the size is that of the buffer.
        unsafe { K32EnumProcesses(pids.as_mut_ptr(), size_of_val(&pids[..]) as u32, &mut used) };
        pids.truncate(used as usize / size_of::<u32>());
        pids.into_iter()
            .filter_map(|pid| {
                let process = Process::open(pid, PROCESS_QUERY_LIMITED_INFORMATION)?;
                let (mut path, mut length) = ([0u16; 1024], 1024);
                // SAFETY: `length` is the size of `path`, and then the number of characters written.
                let done = unsafe { QueryFullProcessImageNameW(process.0, 0, path.as_mut_ptr(), &mut length) };
                (done != 0).then(|| (pid, String::from_utf16_lossy(&path[..length as usize])))
            })
            .collect()
    }

    /// The variables a process was started with. Windows has no call for this, so they are read
    /// where every 64-bit process keeps them: PEB › ProcessParameters › Environment.
    fn environment(pid: u32) -> Option<String> {
        let process = Process::open(pid, PROCESS_QUERY_LIMITED_INFORMATION | PROCESS_VM_READ)?;
        // PROCESS_BASIC_INFORMATION: six words, the second is the address of the PEB.
        let mut basic = [0usize; 6];
        // SAFETY: the size is that of `basic`.
        let status = unsafe {
            NtQueryInformationProcess(
                process.0,
                ProcessBasicInformation,
                basic.as_mut_ptr().cast(),
                size_of_val(&basic) as u32,
                ptr::null_mut(),
            )
        };
        if status != 0 {
            return None;
        }
        let parameters = process.word(basic[1] + 0x20)?;
        let (at, size) = (process.word(parameters + 0x80)?, process.word(parameters + 0x3f0)?);
        let data = process.read(at, size.min(1 << 20))?;
        let text: Vec<u16> = data.as_chunks().0.iter().map(|c| u16::from_ne_bytes(*c)).collect();
        Some(String::from_utf16_lossy(&text))
    }

    /// `8787` must not be found in `87870`.
    fn has(environment: &str, variable: &str) -> bool {
        environment.split('\0').any(|entry| entry.eq_ignore_ascii_case(variable))
    }

    /// Other programs of this user, such as an AI agent, may see and end this process but not read
    /// its memory. Administrators still can.
    pub fn protect_memory() {
        // OW: without this entry the owner could simply change the list back.
        // 0x101001 = SYNCHRONIZE, QUERY_LIMITED_INFORMATION, TERMINATE
        let rules: Vec<u16> = "D:P(A;;0x101001;;;OW)(A;;GA;;;SY)(A;;GA;;;BA)\0".encode_utf16().collect();
        let mut descriptor = ptr::null_mut();
        // SAFETY: `rules` is NUL-terminated; the descriptor is freed once, after its last use.
        unsafe {
            if ConvertStringSecurityDescriptorToSecurityDescriptorW(
                rules.as_ptr(),
                SDDL_REVISION_1,
                &mut descriptor,
                ptr::null_mut(),
            ) != 0
            {
                SetKernelObjectSecurity(GetCurrentProcess(), DACL_SECURITY_INFORMATION, descriptor);
                LocalFree(descriptor);
            }
        }
    }

    fn certutil(args: &[&str]) -> Result<(), String> {
        let root = std::env::var("SystemRoot").unwrap_or_else(|_| r"C:\Windows".into());
        let out = Command::new(format!(r"{root}\System32\certutil.exe"))
            .arg("-user")
            .args(args)
            .creation_flags(CREATE_NO_WINDOW)
            .output()
            .map_err(|e| format!("Could not run certutil: {e}"))?;
        if out.status.success() {
            return Ok(());
        }
        Err(format!(
            "Windows did not change the certificate store. If you chose “No” in its dialog, try again and choose “Yes”. ({})",
            String::from_utf8_lossy(&out.stdout).trim().lines().last().unwrap_or("no details")
        ))
    }

    pub fn trust_ca(dir: &Path, cert_pem: &str) -> Result<(), String> {
        certutil(&["-addstore", "Root", &dir.join("ca.crt").to_string_lossy()])?;
        set_env(dir, cert_pem).map_err(|e| format!("The CA is trusted, but the CLI variables could not be set: {e}"))
    }

    pub fn untrust_ca(dir: &Path) -> Result<(), String> {
        let removed = certutil(&["-delstore", "Root", CA_NAME]);
        // “No” in the Windows dialog keeps the CA, so the CLI tools must keep trusting it too.
        if removed.is_err() && fs::read_to_string(dir.join("ca.crt")).is_ok_and(|pem| is_trusted(dir, &pem)) {
            return removed;
        }
        let env = [NODE, PYTHON].iter().try_for_each(|(name, file)| {
            let path = dir.join(file).to_string_lossy().into_owned();
            restore("Environment", name, |v| v == path)
        });
        broadcast_env();
        removed?;
        env.map_err(|e| format!("The CA is removed, but the CLI variables could not be reset: {e}"))
    }

    fn set_env(dir: &Path, cert_pem: &str) -> io::Result<()> {
        for ((name, file), roots) in [(NODE, String::new()), (PYTHON, ca::public_roots_pem())] {
            let path = dir.join(file).to_string_lossy().into_owned();
            let previous = replace("Environment", name, &path, |v| v == path)?;
            // A corporate bundle that was configured before keeps working inside ours.
            let theirs = previous.and_then(|p| fs::read_to_string(p).ok()).unwrap_or_default();
            fs::write(&path, format!("{cert_pem}\n{theirs}\n{roots}"))?;
        }
        broadcast_env();
        Ok(())
    }

    /// Tells running programs (Explorer, and terminals started from it) to reload variables.
    fn broadcast_env() {
        let name: Vec<u16> = "Environment\0".encode_utf16().collect();
        // SAFETY: `name` is a NUL-terminated string that outlives this synchronous call.
        unsafe {
            SendMessageTimeoutW(
                HWND_BROADCAST,
                WM_SETTINGCHANGE,
                0,
                name.as_ptr() as isize,
                SMTO_ABORTIFHUNG,
                2_000,
                ptr::null_mut(),
            );
        }
    }

    #[cfg(test)]
    mod tests {
        use super::*;

        #[test]
        fn the_program_of_an_installed_app_is_found() {
            for shown in ["Claude", "Claude 19.3", "Claude (User)"] {
                assert!(is_name_of(shown, "Claude"), "{shown}");
            }
            for shown in ["Claude Code", "ClaudeX", "My Claude", ""] {
                assert!(!is_name_of(shown, "Claude"), "{shown}");
            }
            let exe = |icon, folder| program("Claude", icon, folder);
            assert_eq!(exe(r"C:\A\Claude.exe,0", r"C:\B"), Some(r"C:\A\Claude.exe".into()));
            assert_eq!(exe(r"C:\A\app.ico", r"C:\B"), Some(r"C:\B\Claude.exe".into()));
            assert_eq!(exe("", ""), None);
            let manifest =
                r#"<Applications><Application Id="A" Executable="app\A.exe"><Application Id="B" Executable="b.exe">"#;
            assert_eq!(main_program(manifest).as_deref(), Some(r"app\A.exe"));
        }

        #[test]
        fn only_the_app_itself_counts_as_running() {
            let exe = Path::new(r"C:\Users\a\AppData\Local\AnthropicClaude\Claude.exe");
            assert!(is_part_of(r"C:\Users\a\AppData\Local\AnthropicClaude\claude.exe", exe));
            assert!(is_part_of(r"C:\Users\a\AppData\Local\AnthropicClaude\app-1.2\claude.exe", exe));
            assert!(!is_part_of(r"C:\Users\a\.local\bin\claude.exe", exe));
            assert!(!is_part_of(r"C:\Users\a\AppData\Local\AnthropicClaude\Update.exe", exe));
        }

        /// Paint stands in for the Store versions of ChatGPT and Claude.
        #[test]
        #[ignore = "opens a window"]
        fn a_store_app_gets_the_proxy() {
            let exe = packaged("Microsoft.Paint_8wekyb3d8bbwe").expect("Paint is installed");
            let mut child = start(&exe).unwrap();
            std::thread::sleep(std::time::Duration::from_secs(3));
            let own: Vec<_> = processes().into_iter().filter(|(_, path)| is_part_of(path, &exe)).collect();
            let proxied = own
                .iter()
                .all(|(pid, _)| environment(*pid).is_some_and(|e| has(&e, &format!("HTTPS_PROXY={}", proxy_url()))));
            let _ = child.kill();
            child.wait().unwrap();
            println!("{own:?}");
            assert!(!own.is_empty() && proxied);
        }

        #[test]
        fn the_environment_of_another_process_is_read() {
            let start = |proxy: Option<&str>| {
                let mut ping = Command::new("ping");
                ping.args(["-n", "30", "127.0.0.1"]).stdout(Stdio::null()).env_remove("HTTPS_PROXY");
                if let Some(proxy) = proxy {
                    ping.env("HTTPS_PROXY", proxy);
                }
                ping.creation_flags(CREATE_NO_WINDOW).spawn().unwrap()
            };
            let ours = "HTTPS_PROXY=http://127.0.0.1:8787";
            for (proxy, expected) in
                [(Some("http://127.0.0.1:8787"), true), (Some("http://127.0.0.1:87870"), false), (None, false)]
            {
                let mut child = start(proxy);
                std::thread::sleep(std::time::Duration::from_millis(300));
                let (found, listed) = (environment(child.id()), processes().iter().any(|(pid, _)| *pid == child.id()));
                child.kill().unwrap();
                child.wait().unwrap();
                let found = found.expect("readable");
                assert!(listed && found.to_uppercase().contains("SYSTEMROOT="));
                assert_eq!(has(&found, ours), expected, "{proxy:?}");
            }
        }
    }
}

#[cfg(target_os = "macos")]
mod imp {
    use crate::{
        ca::{self, CA_NAME},
        data_dir,
        state::{is_our_pac, pac_url, port},
        system::AiApp,
    };
    use std::{collections::BTreeMap, fs, path::Path, process::Command};

    const NETWORK: &str = "/usr/sbin/networksetup";
    const SECURITY: &str = "/usr/bin/security";
    const LAUNCHCTL: &str = "/bin/launchctl";
    const NODE: (&str, &str) = ("NODE_EXTRA_CA_CERTS", "node-extra.pem");
    const PYTHON: (&str, &str) = ("REQUESTS_CA_BUNDLE", "requests-bundle.pem");

    fn run(program: &str, args: &[&str]) -> Result<String, String> {
        let out = Command::new(program).args(args).output().map_err(|e| format!("Could not run {program}: {e}"))?;
        let text = |bytes: &[u8]| String::from_utf8_lossy(bytes).trim().to_owned();
        // networksetup reports some failures on stdout and still exits with 0.
        if out.status.success() && !out.stdout.starts_with(b"** Error") {
            return Ok(text(&out.stdout));
        }
        let details = format!("{} {}", text(&out.stdout), text(&out.stderr));
        Err(details.trim().lines().last().unwrap_or("no details").to_owned())
    }

    /// Values we replaced: the PAC address of each network service, and variables.
    type Saved = BTreeMap<String, String>;

    fn saved() -> Saved {
        fs::read(data_dir().join("replaced.json"))
            .ok()
            .and_then(|b| serde_json::from_slice(&b).ok())
            .unwrap_or_default()
    }

    fn save(values: &Saved) -> Result<(), String> {
        let dir = data_dir();
        fs::create_dir_all(&dir)
            .and_then(|_| fs::write(dir.join("replaced.json"), serde_json::to_vec_pretty(values)?))
            .map_err(|e| format!("Could not remember the current settings, so nothing was changed: {e}"))
    }

    /// The first line explains the asterisk, which marks a disabled service.
    pub(super) fn parse_services(list: &str) -> Vec<&str> {
        list.lines().skip(1).filter(|l| !l.is_empty() && !l.starts_with('*')).collect()
    }

    /// `URL: http://…` and `Enabled: Yes`
    pub(super) fn parse_pac(text: &str) -> (Option<&str>, bool) {
        let field = |name| text.lines().find_map(|l| l.strip_prefix(name)).map(str::trim);
        (field("URL:").filter(|u| !u.is_empty() && *u != "(null)"), field("Enabled:") == Some("Yes"))
    }

    pub fn set_pac(on: bool) -> Result<(), String> {
        let fail = |e| format!("Could not change the macOS proxy setting: {e}");
        let list = run(NETWORK, &["-listallnetworkservices"]).map_err(fail)?;
        let mut before = saved();
        let ours = pac_url();
        let (mut changed, mut error) = (0, None);
        for service in parse_services(&list) {
            let Ok(text) = run(NETWORK, &["-getautoproxyurl", service]) else { continue };
            let (url, enabled) = parse_pac(&text);
            let is_ours = url.is_some_and(is_our_pac);
            let slot = format!("proxy:{service}");
            let result = if on {
                if let Some(url) = url.filter(|_| !is_ours) {
                    before.insert(slot, format!("{} {url}", if enabled { "on" } else { "off" }));
                    save(&before)?;
                }
                run(NETWORK, &["-setautoproxyurl", service, &ours])
            } else {
                let previous = before.remove(&slot);
                if !is_ours {
                    continue;
                }
                // networksetup cannot delete the address; a blank one is the closest it accepts.
                let (state, url) = previous.as_deref().and_then(|p| p.split_once(' ')).unwrap_or(("off", " "));
                run(NETWORK, &["-setautoproxyurl", service, url])
                    .and_then(|_| run(NETWORK, &["-setautoproxystate", service, state]))
            };
            match result {
                Ok(_) => changed += 1,
                Err(e) => error = Some(e),
            }
        }
        if !on {
            // Keep what could not be put back, so that the next start tries again.
            return match error {
                Some(e) => Err(fail(e)),
                None if before != saved() => save(&before),
                None => Ok(()),
            };
        }
        set_env();
        match error {
            Some(e) if changed == 0 => Err(fail(e)),
            _ => Ok(()),
        }
    }

    pub fn is_trusted(dir: &Path, _cert_pem: &str) -> bool {
        run(SECURITY, &["verify-cert", "-c", &dir.join("ca.crt").to_string_lossy(), "-l", "-L", "-q", "-p", "basic"])
            .is_ok()
    }

    fn keychain() -> String {
        format!("{}/Library/Keychains/login.keychain-db", std::env::var("HOME").unwrap_or_default())
    }

    /// macOS asks for the user's password in its own window.
    pub fn trust_ca(dir: &Path, cert_pem: &str) -> Result<(), String> {
        let crt = dir.join("ca.crt");
        let args = ["add-trusted-cert", "-r", "trustRoot", "-p", "ssl", "-p", "basic", "-k", &keychain()];
        run(SECURITY, &[&args[..], &[&*crt.to_string_lossy()]].concat())
            .map_err(|e| format!("macOS did not trust the certificate. Try again and confirm in its window. ({e})"))?;
        write_bundles(dir, cert_pem)
            .map_err(|e| format!("The CA is trusted, but the CLI variables could not be set: {e}"))?;
        set_env();
        Ok(())
    }

    pub fn untrust_ca(dir: &Path) -> Result<(), String> {
        if is_trusted(dir, "") {
            let crt = dir.join("ca.crt");
            run(SECURITY, &["remove-trusted-cert", &crt.to_string_lossy()]).map_err(|e| {
                format!("macOS did not remove the certificate. Try again and confirm in its window. ({e})")
            })?;
        }
        // Fails when it is not there, which is the goal.
        while run(SECURITY, &["delete-certificate", "-c", CA_NAME, &keychain()]).is_ok() {}
        let mut before = saved();
        for (name, file) in [NODE, PYTHON] {
            let path = dir.join(file);
            if run(LAUNCHCTL, &["getenv", name]).is_ok_and(|v| Path::new(&v) == path) {
                let _ = match before.remove(name) {
                    Some(old) => run(LAUNCHCTL, &["setenv", name, &old]),
                    None => run(LAUNCHCTL, &["unsetenv", name]),
                };
            }
            let _ = fs::remove_file(path);
        }
        if before != saved() { save(&before) } else { Ok(()) }
    }

    /// A bundle that was configured before keeps working inside ours.
    fn write_bundles(dir: &Path, cert_pem: &str) -> std::io::Result<()> {
        let mut before = saved();
        for ((name, file), roots) in [(NODE, String::new()), (PYTHON, ca::public_roots_pem())] {
            let path = dir.join(file);
            let current = run(LAUNCHCTL, &["getenv", name]).unwrap_or_default();
            if !current.is_empty() && Path::new(&current) != path {
                before.insert(name.into(), current);
            }
            let theirs = before.get(name).and_then(|p| fs::read_to_string(p).ok()).unwrap_or_default();
            fs::write(&path, format!("{cert_pem}\n{theirs}\n{roots}"))?;
        }
        if before != saved() { save(&before).map_err(std::io::Error::other) } else { Ok(()) }
    }

    /// For apps and terminals started from now on. macOS forgets these variables at logout, so
    /// they are set again whenever the shield goes on.
    fn set_env() {
        for (name, file) in [NODE, PYTHON] {
            let path = data_dir().join("certs").join(file);
            if path.exists() {
                let _ = run(LAUNCHCTL, &["setenv", name, &path.to_string_lossy()]);
            }
        }
    }

    /// Their agents are separate Go, Rust or Node.js programs that send the prompts themselves.
    const OWN_CONNECTION: [(&str, &str); 3] = [
        ("Antigravity", "/Applications/Antigravity.app"),
        ("ChatGPT", "/Applications/ChatGPT.app"),
        ("Claude", "/Applications/Claude.app"),
    ];

    pub fn ai_apps() -> Vec<AiApp> {
        let proxy = format!("HTTPS_PROXY={}", proxy_url());
        let installed = OWN_CONNECTION.into_iter().filter(|(_, path)| Path::new(path).exists());
        installed
            .map(|(name, path)| {
                let pids = run("/usr/bin/pgrep", &["-f", &format!("^{path}/Contents/MacOS/")]).unwrap_or_default();
                let state = match pids.lines().next() {
                    None => "closed",
                    Some(pid)
                        if run("/bin/ps", &["-Eww", "-o", "command=", "-p", pid]).is_ok_and(|e| has(&e, &proxy)) =>
                    {
                        "protected"
                    }
                    Some(_) => "unprotected",
                };
                AiApp { name, state }
            })
            .collect()
    }

    /// `8787` must not be found in `87870`.
    pub(super) fn has(environment: &str, variable: &str) -> bool {
        environment.split_whitespace().any(|word| word == variable)
    }

    /// Only this app gets the variables. Set for the whole session, they would leave every terminal
    /// without internet after GhostPrompt quits.
    pub fn open_app(name: &str) -> Result<(), String> {
        let app = ai_apps().into_iter().find(|a| a.name == name).ok_or("This app is not installed.")?;
        if app.state != "closed" {
            return Err(format!("{name} is still running. Quit it completely, then open it from here."));
        }
        let (proxy, certs, local) = (proxy_url(), data_dir().join("certs"), "localhost,127.0.0.1,::1");
        let mut open = Command::new("/usr/bin/open");
        open.args(["-a", OWN_CONNECTION.iter().find(|(n, _)| *n == name).map_or("", |(_, path)| path)]);
        for (key, value) in [
            ("HTTPS_PROXY", &*proxy),
            ("https_proxy", &proxy),
            ("NO_PROXY", local),
            ("no_proxy", local),
            ("NODE_USE_ENV_PROXY", "1"),
            (NODE.0, &certs.join(NODE.1).to_string_lossy()),
            ("CODEX_CA_CERTIFICATE", &certs.join("ca.crt").to_string_lossy()),
        ] {
            open.args(["--env", &format!("{key}={value}")]);
        }
        let done = open.status().is_ok_and(|s| s.success());
        if done { Ok(()) } else { Err(format!("macOS could not open {name}.")) }
    }

    fn proxy_url() -> String {
        format!("http://127.0.0.1:{}", port())
    }

    /// Keeps debuggers and core dumps away from the vault. The hardened runtime of the signed app
    /// already refuses other programs of the same user.
    pub fn protect_memory() {
        let none = libc::rlimit { rlim_cur: 0, rlim_max: 0 };
        // SAFETY: plain system calls on this process; `none` outlives the call.
        unsafe {
            libc::setrlimit(libc::RLIMIT_CORE, &none);
            libc::ptrace(libc::PT_DENY_ATTACH, 0, std::ptr::null_mut(), 0);
        }
    }

    #[cfg(test)]
    mod tests {
        use super::*;

        #[test]
        fn networksetup_output_is_understood() {
            let list =
                "An asterisk (*) denotes that a network service is disabled.\nThunderbolt Bridge\nWi-Fi\n*Old LAN\n";
            assert_eq!(parse_services(list), ["Thunderbolt Bridge", "Wi-Fi"]);
            assert_eq!(parse_pac("URL: (null)\nEnabled: No"), (None, false));
            assert_eq!(parse_pac("URL:  \nEnabled: No"), (None, false));
            assert_eq!(parse_pac("URL: http://p.corp/a.pac\nEnabled: Yes"), (Some("http://p.corp/a.pac"), true));
        }

        #[test]
        fn a_longer_port_is_not_our_proxy() {
            let ours = "HTTPS_PROXY=http://127.0.0.1:8787";
            assert!(has("/Applications/X.app/Contents/MacOS/X HOME=/a HTTPS_PROXY=http://127.0.0.1:8787 Z=1", ours));
            assert!(!has("X HTTPS_PROXY=http://127.0.0.1:87870", ours));
            assert!(!has("X HOME=/a", ours));
        }

        #[test]
        fn a_new_ca_is_not_trusted() {
            let dir = std::env::temp_dir().join("ghostprompt-ca-test");
            let ca = ca::Ca::load_or_create(&dir).unwrap();
            assert!(!is_trusted(&ca.dir, &ca.cert_pem));
            fs::remove_dir_all(dir).unwrap();
        }
    }
}

#[cfg(not(any(windows, target_os = "macos")))]
mod imp {
    use std::path::Path;

    pub fn set_pac(_on: bool) -> Result<(), String> {
        Ok(())
    }

    pub fn is_trusted(_dir: &Path, _cert_pem: &str) -> bool {
        false
    }

    pub fn trust_ca(_dir: &Path, _cert_pem: &str) -> Result<(), String> {
        Err("Installing the CA works on Windows and macOS only.".into())
    }

    pub fn untrust_ca(_dir: &Path) -> Result<(), String> {
        Err("Removing the CA works on Windows and macOS only.".into())
    }

    pub fn ai_apps() -> Vec<crate::system::AiApp> {
        vec![]
    }

    pub fn open_app(_name: &str) -> Result<(), String> {
        Err("Opening apps from here works on Windows and macOS only.".into())
    }

    pub fn protect_memory() {}
}
