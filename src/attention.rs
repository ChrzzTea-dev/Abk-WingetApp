//! Macht auf das App-Fenster aufmerksam, auch wenn es minimiert ist.
//!
//! Ein minimiertes Fenster wird von eframe nicht mehr gezeichnet, `update`
//! läuft dann nicht. Deshalb geht das hier direkt über Windows und darf aus
//! jedem Thread aufgerufen werden.

/// Holt das Fenster nach vorn (für Verbindungsanfragen, die ablaufen).
pub fn show_window() {
    #[cfg(windows)]
    win::alert(true);
}

/// Lässt nur das Symbol in der Taskleiste blinken (für Chat-Nachrichten).
pub fn flash_window() {
    #[cfg(windows)]
    win::alert(false);
}

#[cfg(windows)]
mod win {
    use std::ffi::c_void;

    type Hwnd = *mut c_void;

    #[repr(C)]
    struct FlashInfo {
        size: u32,
        hwnd: Hwnd,
        flags: u32,
        count: u32,
        timeout: u32,
    }

    const SW_RESTORE: i32 = 9;
    /// Symbol in der Taskleiste, bis das Fenster im Vordergrund ist.
    const FLASHW_TRAY_UNTIL_FOREGROUND: u32 = 0x2 | 0xC;

    #[link(name = "user32")]
    extern "system" {
        fn EnumWindows(callback: extern "system" fn(Hwnd, isize) -> i32, param: isize) -> i32;
        fn GetWindowThreadProcessId(hwnd: Hwnd, process: *mut u32) -> u32;
        fn GetWindowTextW(hwnd: Hwnd, text: *mut u16, max: i32) -> i32;
        fn IsWindowVisible(hwnd: Hwnd) -> i32;
        fn IsIconic(hwnd: Hwnd) -> i32;
        fn ShowWindowAsync(hwnd: Hwnd, cmd: i32) -> i32;
        fn SetForegroundWindow(hwnd: Hwnd) -> i32;
        fn FlashWindowEx(info: *const FlashInfo) -> i32;
    }

    /// Merkt sich in `param` (Zeiger auf `Hwnd`) das Hauptfenster dieser App.
    extern "system" fn find_own(hwnd: Hwnd, param: isize) -> i32 {
        let mut process = 0;
        let mut text = [0u16; 64];
        // SAFETY: `hwnd` kommt von Windows, die Puffer gehören uns.
        unsafe {
            GetWindowThreadProcessId(hwnd, &mut process);
            if process != std::process::id() || IsWindowVisible(hwnd) == 0 {
                return 1;
            }
            let len = GetWindowTextW(hwnd, text.as_mut_ptr(), text.len() as i32).max(0) as usize;
            if !String::from_utf16_lossy(&text[..len]).starts_with(crate::app::APP_NAME) {
                return 1;
            }
            *(param as *mut Hwnd) = hwnd;
        }
        0 // gefunden, aufhören
    }

    pub fn alert(raise: bool) {
        let mut hwnd: Hwnd = std::ptr::null_mut();
        // SAFETY: `hwnd` lebt länger als der Aufruf von EnumWindows; alle
        // weiteren Funktionen vertragen auch ein inzwischen geschlossenes Fenster.
        unsafe {
            EnumWindows(find_own, &mut hwnd as *mut Hwnd as isize);
            if hwnd.is_null() {
                return;
            }
            if raise {
                if IsIconic(hwnd) != 0 {
                    ShowWindowAsync(hwnd, SW_RESTORE);
                }
                // Windows darf das ablehnen - dann blinkt das Symbol.
                SetForegroundWindow(hwnd);
            }
            FlashWindowEx(&FlashInfo {
                size: std::mem::size_of::<FlashInfo>() as u32,
                hwnd,
                flags: FLASHW_TRAY_UNTIL_FOREGROUND,
                count: 5,
                timeout: 0,
            });
        }
    }
}
