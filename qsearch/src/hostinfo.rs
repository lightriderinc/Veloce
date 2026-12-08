// Facts about the computer a run covers: host name, operating system with
// major and minor version (OMB M-23-02 Section II item 6), and architecture.
// Read from local sources only.
use std::fs;
#[cfg(any(target_os = "windows", target_os = "macos"))]
use std::process::Command;

pub struct HostInfo {
    pub hostname: String,
    pub os_name: String,    // "Ubuntu", "Microsoft Windows 11 Pro", "macOS"
    pub os_version: String, // major.minor[.build]
    pub os_detail: String,  // kernel release or build label
    pub arch: String,
}

impl HostInfo {
    // One line for reports: name, version, and detail when known.
    pub fn os_label(&self) -> String {
        let mut label = self.os_name.clone();
        if !self.os_version.is_empty() {
            label.push(' ');
            label.push_str(&self.os_version);
        }
        if !self.os_detail.is_empty() {
            label.push_str(&format!(" ({})", self.os_detail));
        }
        label
    }
}

pub fn hostname() -> String {
    for var in ["COMPUTERNAME", "HOSTNAME"] {
        if let Ok(value) = std::env::var(var) {
            if !value.trim().is_empty() {
                return value.trim().to_string();
            }
        }
    }
    for path in ["/proc/sys/kernel/hostname", "/etc/hostname"] {
        if let Ok(value) = fs::read_to_string(path) {
            if !value.trim().is_empty() {
                return value.trim().to_string();
            }
        }
    }
    "unknown-host".to_string()
}

#[cfg(any(target_os = "linux", test))]
// Value of KEY in an os-release file (quotes removed).
pub fn os_release_value(text: &str, key: &str) -> String {
    text.lines()
        .find_map(|line| line.strip_prefix(key).and_then(|rest| rest.strip_prefix('=')))
        .map(|value| value.trim().trim_matches('"').to_string())
        .unwrap_or_default()
}

#[cfg(any(target_os = "windows", test))]
// "Microsoft Windows [Version 10.0.22631.4460]" -> "10.0.22631.4460".
pub fn windows_version(ver_output: &str) -> String {
    ver_output
        .split(['[', ']'])
        .nth(1)
        .and_then(|inner| inner.split_whitespace().last())
        .unwrap_or("")
        .to_string()
}

#[cfg(any(target_os = "windows", test))]
// The registry still names Windows 11 "Windows 10"; the build number decides.
pub fn windows_product(product_name: &str, version: &str) -> String {
    let build: u32 = version
        .split('.')
        .nth(2)
        .and_then(|b| b.parse().ok())
        .unwrap_or(0);
    let mut name = product_name.trim().to_string();
    if build >= 22000 && name.contains("Windows 10") {
        name = name.replace("Windows 10", "Windows 11");
    }
    if name.is_empty() {
        name = "Windows".to_string();
    }
    if name.starts_with("Microsoft") {
        name
    } else {
        format!("Microsoft {}", name)
    }
}

#[cfg(target_os = "linux")]
fn os() -> (String, String, String) {
    let text = fs::read_to_string("/etc/os-release")
        .or_else(|_| fs::read_to_string("/usr/lib/os-release"))
        .unwrap_or_default();
    let mut name = os_release_value(&text, "NAME");
    if name.is_empty() {
        name = "Linux".to_string();
    }
    let kernel = fs::read_to_string("/proc/sys/kernel/osrelease")
        .map(|k| format!("kernel {}", k.trim()))
        .unwrap_or_default();
    (name, os_release_value(&text, "VERSION_ID"), kernel)
}

#[cfg(target_os = "windows")]
fn os() -> (String, String, String) {
    let version = Command::new("cmd")
        .args(["/d", "/c", "ver"])
        .output()
        .map(|o| windows_version(&String::from_utf8_lossy(&o.stdout)))
        .unwrap_or_default();
    let query = |value: &str| -> String {
        Command::new("reg.exe")
            .args([
                "query",
                r"HKLM\SOFTWARE\Microsoft\Windows NT\CurrentVersion",
                "/v",
                value,
            ])
            .output()
            .ok()
            .map(|o| String::from_utf8_lossy(&o.stdout).to_string())
            .and_then(|text| {
                text.lines()
                    .find(|line| line.contains("REG_SZ"))
                    .and_then(|line| line.split("REG_SZ").nth(1))
                    .map(|v| v.trim().to_string())
            })
            .unwrap_or_default()
    };
    let name = windows_product(&query("ProductName"), &version);
    (name, version, query("DisplayVersion"))
}

#[cfg(target_os = "macos")]
fn os() -> (String, String, String) {
    let read = |flag: &str| -> String {
        Command::new("sw_vers")
            .arg(flag)
            .output()
            .map(|o| String::from_utf8_lossy(&o.stdout).trim().to_string())
            .unwrap_or_default()
    };
    let mut name = read("-productName");
    if name.is_empty() {
        name = "macOS".to_string();
    }
    let build = read("-buildVersion");
    (
        name,
        read("-productVersion"),
        if build.is_empty() { build } else { format!("build {}", build) },
    )
}

#[cfg(not(any(target_os = "linux", target_os = "windows", target_os = "macos")))]
fn os() -> (String, String, String) {
    (std::env::consts::OS.to_string(), String::new(), String::new())
}

pub fn collect() -> HostInfo {
    let (os_name, os_version, os_detail) = os();
    HostInfo {
        hostname: hostname(),
        os_name,
        os_version,
        os_detail,
        arch: std::env::consts::ARCH.to_string(),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn windows_version_and_product_name() {
        let version = windows_version("\r\nMicrosoft Windows [Version 10.0.22631.4460]\r\n");
        assert_eq!(version, "10.0.22631.4460");
        assert_eq!(windows_product("Windows 10 Pro", &version), "Microsoft Windows 11 Pro");
        assert_eq!(windows_product("Windows 10 Pro", "10.0.19045.5131"), "Microsoft Windows 10 Pro");
        assert_eq!(windows_product("", ""), "Microsoft Windows");
        assert_eq!(windows_version("unexpected"), "");
    }

    #[test]
    fn os_release_fields() {
        let text = "NAME=\"Ubuntu\"\nVERSION_ID=\"22.04\"\nID=ubuntu\n";
        assert_eq!(os_release_value(text, "NAME"), "Ubuntu");
        assert_eq!(os_release_value(text, "VERSION_ID"), "22.04");
        assert_eq!(os_release_value(text, "MISSING"), "");
    }
}
