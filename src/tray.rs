#[cfg(windows)]
mod win_impl {
    use std::cell::RefCell;
    use std::ffi::OsStr;
    use std::mem::{size_of, zeroed};
    use std::os::windows::ffi::OsStrExt;
    use std::ptr::{null, null_mut};

    use serde_json::json;
    use tokio::sync::oneshot;
    use windows_sys::Win32::Foundation::{HWND, LPARAM, LRESULT, POINT, WPARAM};
    use windows_sys::Win32::System::LibraryLoader::GetModuleHandleW;
    use windows_sys::Win32::UI::Shell::{
        ShellExecuteW, Shell_NotifyIconW, NIF_ICON, NIF_INFO, NIF_MESSAGE, NIF_TIP, NIIF_INFO,
        NIIF_NOSOUND, NIIF_USER, NIM_ADD, NIM_DELETE, NIM_MODIFY, NIN_BALLOONUSERCLICK,
        NOTIFYICONDATAW,
    };
    use windows_sys::Win32::UI::WindowsAndMessaging::{
        AppendMenuW, CreateIconFromResourceEx, CreatePopupMenu, CreateWindowExW, DefWindowProcW,
        DestroyIcon, DestroyMenu, DispatchMessageW, GetCursorPos, GetMessageW, GetSystemMetrics,
        LoadCursorW, LoadIconW, PostMessageW, PostQuitMessage, RegisterClassW, SetForegroundWindow,
        TrackPopupMenu, TranslateMessage, HICON, IDC_ARROW, IDI_APPLICATION, MF_CHECKED,
        MF_SEPARATOR, MF_STRING, MF_UNCHECKED, MSG, SM_CXICON, SM_CXSMICON, SM_CYICON, SM_CYSMICON,
        SW_SHOWNORMAL, TPM_NONOTIFY, TPM_RETURNCMD, TPM_RIGHTBUTTON, WM_COMMAND, WM_DESTROY,
        WM_LBUTTONDBLCLK, WM_RBUTTONUP, WM_USER, WNDCLASSW,
    };

    use crate::config::ApprovalMode;
    use crate::state::AppState;

    const TRAY_ICON_PNG: &[u8] = include_bytes!("../assets/tray-icon.png");
    const WM_TRAY_CALLBACK: u32 = WM_USER + 42;
    const TRAY_ICON_ID: u32 = 1;

    const CMD_OPEN_ADMIN: u32 = 1001;
    const CMD_MODE_STRICT: u32 = 1002;
    const CMD_MODE_AUTO: u32 = 1003;
    const CMD_MODE_TURBO: u32 = 1004;
    const CMD_KILL_ALL: u32 = 1005;
    const CMD_QUIT: u32 = 1006;

    struct TrayContext {
        state: AppState,
        admin_url: String,
        hwnd: HWND,
        hicon: HICON,
        shutdown_tx: Option<oneshot::Sender<()>>,
    }

    thread_local! {
        static TRAY_CTX: RefCell<Option<TrayContext>> = const { RefCell::new(None) };
    }

    fn to_wide(s: &str) -> Vec<u16> {
        OsStr::new(s).encode_wide().chain(Some(0)).collect()
    }

    fn copy_wide_into(dst: &mut [u16], text: &str) {
        let max_len = dst.len().saturating_sub(1);
        dst.fill(0);
        for (slot, ch) in dst.iter_mut().take(max_len).zip(text.encode_utf16()) {
            *slot = ch;
        }
    }

    fn mode_label(mode: ApprovalMode) -> &'static str {
        match mode {
            ApprovalMode::Strict => "Request Review (Strict)",
            ApprovalMode::CautiousAutoApprove => "Auto (Cautious)",
            ApprovalMode::Turbo => "Turbo",
        }
    }

    pub fn open_url_in_browser(url: &str) {
        let op = to_wide("open");
        let target = to_wide(url);
        unsafe {
            ShellExecuteW(
                null_mut(),
                op.as_ptr(),
                target.as_ptr(),
                null(),
                null(),
                SW_SHOWNORMAL,
            );
        }
    }

    fn update_tray_tooltip(hwnd: HWND, hicon: HICON, mode: ApprovalMode) {
        let mut nid: NOTIFYICONDATAW = unsafe { zeroed() };
        nid.cbSize = size_of::<NOTIFYICONDATAW>() as u32;
        nid.hWnd = hwnd;
        nid.uID = TRAY_ICON_ID;
        nid.uFlags = NIF_ICON | NIF_MESSAGE | NIF_TIP;
        nid.uCallbackMessage = WM_TRAY_CALLBACK;
        nid.hIcon = hicon;
        copy_wide_into(
            &mut nid.szTip,
            &format!("Muse Local Harness — {}", mode_label(mode)),
        );
        unsafe {
            Shell_NotifyIconW(NIM_MODIFY, &nid);
        }
    }

    fn show_startup_notification(hwnd: HWND, balloon_icon: HICON, is_custom: bool, admin_url: &str) {
        let mut nid: NOTIFYICONDATAW = unsafe { zeroed() };
        nid.cbSize = size_of::<NOTIFYICONDATAW>() as u32;
        nid.hWnd = hwnd;
        nid.uID = TRAY_ICON_ID;
        nid.uFlags = NIF_INFO;
        copy_wide_into(&mut nid.szInfoTitle, "Muse Local Harness is running");
        copy_wide_into(
            &mut nid.szInfo,
            &format!(
                "Click here or double-click the orange M tray icon (^ if hidden) to open {admin_url}"
            ),
        );
        if is_custom && !balloon_icon.is_null() {
            nid.dwInfoFlags = NIIF_USER | NIIF_NOSOUND;
            nid.hBalloonIcon = balloon_icon;
        } else {
            nid.dwInfoFlags = NIIF_INFO | NIIF_NOSOUND;
        }
        unsafe {
            Shell_NotifyIconW(NIM_MODIFY, &nid);
        }
    }

    fn set_approval_mode_from_tray(mode: ApprovalMode) {
        let maybe_ctx = TRAY_CTX.with(|c| {
            c.borrow()
                .as_ref()
                .map(|ctx| (ctx.state.clone(), ctx.hwnd, ctx.hicon))
        });
        let Some((state, hwnd, hicon)) = maybe_ctx else {
            return;
        };

        let saved = {
            let mut cfg = state.config.write().expect("config rwlock poisoned");
            let mut candidate = cfg.clone();
            candidate.approval_mode = mode;
            match candidate.save(&state.config_path) {
                Ok(()) => {
                    *cfg = candidate;
                    true
                }
                Err(e) => {
                    tracing::error!("tray failed to save config.json: {e}");
                    false
                }
            }
        };

        if saved {
            state.audit.log(
                "tray_approval_mode_updated",
                "admin",
                "human-operator",
                "ok",
                json!({ "approval_mode": mode }),
            );
            update_tray_tooltip(hwnd, hicon, mode);
        }
    }

    fn show_context_menu(hwnd: HWND) {
        let snapshot = TRAY_CTX.with(|c| {
            c.borrow()
                .as_ref()
                .map(|ctx| ctx.state.config_snapshot().approval_mode)
        });
        let Some(current_mode) = snapshot else {
            return;
        };

        unsafe {
            let hmenu = CreatePopupMenu();
            if hmenu.is_null() {
                return;
            }

            let open_lbl = to_wide("Open Admin Panel (127.0.0.1:18791)");
            let strict_lbl = to_wide("Mode: Request Review (Strict)");
            let auto_lbl = to_wide("Mode: Auto (Cautious)");
            let turbo_lbl = to_wide("Mode: Turbo");
            let kill_lbl = to_wide("Kill Active Jobs && Dev Servers");
            let quit_lbl = to_wide("Quit Muse Local Harness");

            let flag_for = |m: ApprovalMode| -> u32 {
                if current_mode == m {
                    MF_STRING | MF_CHECKED
                } else {
                    MF_STRING | MF_UNCHECKED
                }
            };

            AppendMenuW(hmenu, MF_STRING, CMD_OPEN_ADMIN as usize, open_lbl.as_ptr());
            AppendMenuW(hmenu, MF_SEPARATOR, 0, null());
            AppendMenuW(
                hmenu,
                flag_for(ApprovalMode::Strict),
                CMD_MODE_STRICT as usize,
                strict_lbl.as_ptr(),
            );
            AppendMenuW(
                hmenu,
                flag_for(ApprovalMode::CautiousAutoApprove),
                CMD_MODE_AUTO as usize,
                auto_lbl.as_ptr(),
            );
            AppendMenuW(
                hmenu,
                flag_for(ApprovalMode::Turbo),
                CMD_MODE_TURBO as usize,
                turbo_lbl.as_ptr(),
            );
            AppendMenuW(hmenu, MF_SEPARATOR, 0, null());
            AppendMenuW(hmenu, MF_STRING, CMD_KILL_ALL as usize, kill_lbl.as_ptr());
            AppendMenuW(hmenu, MF_STRING, CMD_QUIT as usize, quit_lbl.as_ptr());

            let mut pt: POINT = zeroed();
            GetCursorPos(&mut pt);
            SetForegroundWindow(hwnd);
            let cmd = TrackPopupMenu(
                hmenu,
                TPM_RIGHTBUTTON | TPM_NONOTIFY | TPM_RETURNCMD,
                pt.x,
                pt.y,
                0,
                hwnd,
                null(),
            );
            DestroyMenu(hmenu);
            // Required per Win32 docs after TrackPopupMenu on a tray window
            PostMessageW(hwnd, 0, 0, 0);

            if cmd > 0 {
                handle_command(cmd as u32);
            }
        }
    }

    fn handle_command(cmd_id: u32) {
        match cmd_id {
            CMD_OPEN_ADMIN => {
                let url = TRAY_CTX.with(|c| c.borrow().as_ref().map(|ctx| ctx.admin_url.clone()));
                if let Some(u) = url {
                    open_url_in_browser(&u);
                }
            }
            CMD_MODE_STRICT => set_approval_mode_from_tray(ApprovalMode::Strict),
            CMD_MODE_AUTO => set_approval_mode_from_tray(ApprovalMode::CautiousAutoApprove),
            CMD_MODE_TURBO => set_approval_mode_from_tray(ApprovalMode::Turbo),
            CMD_KILL_ALL => {
                let state = TRAY_CTX.with(|c| c.borrow().as_ref().map(|ctx| ctx.state.clone()));
                if let Some(st) = state {
                    let killed_process = st.active_job.kill_active();
                    let stopped_servers = st.bg_servers.stop_all();
                    st.tasks.clear_all_loops();
                    st.approvals
                        .cancel_all_pending("Killed via System Tray");
                    st.audit.log(
                        "tray_kill_all",
                        "admin",
                        "human-operator",
                        "killed",
                        json!({
                            "killed_process": killed_process,
                            "stopped_servers": stopped_servers,
                        }),
                    );
                }
            }
            CMD_QUIT => {
                let quit_info = TRAY_CTX.with(|c| {
                    c.borrow_mut().as_mut().map(|ctx| {
                        let _ = ctx.state.active_job.kill_active();
                        let _ = ctx.state.bg_servers.stop_all();
                        (ctx.hwnd, ctx.shutdown_tx.take())
                    })
                });
                if let Some((hwnd, shutdown_tx)) = quit_info {
                    if let Some(tx) = shutdown_tx {
                        let _ = tx.send(());
                    }
                    unsafe {
                        let mut nid: NOTIFYICONDATAW = zeroed();
                        nid.cbSize = size_of::<NOTIFYICONDATAW>() as u32;
                        nid.hWnd = hwnd;
                        nid.uID = TRAY_ICON_ID;
                        Shell_NotifyIconW(NIM_DELETE, &nid);
                        PostQuitMessage(0);
                    }
                }
            }
            _ => {}
        }
    }

    unsafe extern "system" fn tray_wnd_proc(
        hwnd: HWND,
        msg: u32,
        wparam: WPARAM,
        lparam: LPARAM,
    ) -> LRESULT {
        match msg {
            WM_TRAY_CALLBACK => {
                let ev = (lparam as u32) & 0xFFFF;
                if ev == WM_LBUTTONDBLCLK || ev == NIN_BALLOONUSERCLICK {
                    handle_command(CMD_OPEN_ADMIN);
                } else if ev == WM_RBUTTONUP {
                    show_context_menu(hwnd);
                }
                0
            }
            WM_COMMAND => {
                handle_command((wparam as u32) & 0xFFFF);
                0
            }
            WM_DESTROY => {
                let mut nid: NOTIFYICONDATAW = zeroed();
                nid.cbSize = size_of::<NOTIFYICONDATAW>() as u32;
                nid.hWnd = hwnd;
                nid.uID = TRAY_ICON_ID;
                Shell_NotifyIconW(NIM_DELETE, &nid);
                PostQuitMessage(0);
                0
            }
            _ => DefWindowProcW(hwnd, msg, wparam, lparam),
        }
    }

    pub fn spawn_tray_thread(
        state: AppState,
        admin_url: String,
        shutdown_tx: oneshot::Sender<()>,
    ) {
        std::thread::spawn(move || unsafe {
            let hinstance = GetModuleHandleW(null());
            let class_name = to_wide("MuseLocalHarnessTrayClass");

            let wc = WNDCLASSW {
                style: 0,
                lpfnWndProc: Some(tray_wnd_proc),
                cbClsExtra: 0,
                cbWndExtra: 0,
                hInstance: hinstance,
                hIcon: null_mut(),
                hCursor: LoadCursorW(null_mut(), IDC_ARROW),
                hbrBackground: null_mut(),
                lpszMenuName: null(),
                lpszClassName: class_name.as_ptr(),
            };
            RegisterClassW(&wc);

            let title = to_wide("Muse Local Harness Tray");
            let hwnd = CreateWindowExW(
                0,
                class_name.as_ptr(),
                title.as_ptr(),
                0,
                0,
                0,
                0,
                0,
                null_mut(),
                null_mut(),
                hinstance,
                null(),
            );
            if hwnd.is_null() {
                tracing::warn!("Failed to create Windows tray message window");
                return;
            }

            let cx = GetSystemMetrics(SM_CXSMICON).max(16);
            let cy = GetSystemMetrics(SM_CYSMICON).max(16);
            let custom_icon = CreateIconFromResourceEx(
                TRAY_ICON_PNG.as_ptr(),
                TRAY_ICON_PNG.len() as u32,
                1,
                0x0003_0000,
                cx,
                cy,
                0,
            );
            let is_custom = !custom_icon.is_null();
            let hicon = if is_custom {
                custom_icon
            } else {
                LoadIconW(null_mut(), IDI_APPLICATION)
            };

            let lg_cx = GetSystemMetrics(SM_CXICON).max(32);
            let lg_cy = GetSystemMetrics(SM_CYICON).max(32);
            let balloon_icon = CreateIconFromResourceEx(
                TRAY_ICON_PNG.as_ptr(),
                TRAY_ICON_PNG.len() as u32,
                1,
                0x0003_0000,
                lg_cx,
                lg_cy,
                0,
            );
            let has_balloon_icon = !balloon_icon.is_null();

            let current_mode = state.config_snapshot().approval_mode;
            let mut nid: NOTIFYICONDATAW = zeroed();
            nid.cbSize = size_of::<NOTIFYICONDATAW>() as u32;
            nid.hWnd = hwnd;
            nid.uID = TRAY_ICON_ID;
            nid.uFlags = NIF_ICON | NIF_MESSAGE | NIF_TIP;
            nid.uCallbackMessage = WM_TRAY_CALLBACK;
            nid.hIcon = hicon;
            copy_wide_into(
                &mut nid.szTip,
                &format!("Muse Local Harness — {}", mode_label(current_mode)),
            );
            Shell_NotifyIconW(NIM_ADD, &nid);
            show_startup_notification(
                hwnd,
                if has_balloon_icon { balloon_icon } else { hicon },
                has_balloon_icon || is_custom,
                &admin_url,
            );

            TRAY_CTX.with(|c| {
                *c.borrow_mut() = Some(TrayContext {
                    state,
                    admin_url,
                    hwnd,
                    hicon,
                    shutdown_tx: Some(shutdown_tx),
                });
            });

            let mut msg: MSG = zeroed();
            while GetMessageW(&mut msg, null_mut(), 0, 0) > 0 {
                TranslateMessage(&msg);
                DispatchMessageW(&msg);
            }

            if has_balloon_icon {
                DestroyIcon(balloon_icon);
            }
            if is_custom {
                DestroyIcon(hicon);
            }
            TRAY_CTX.with(|c| {
                *c.borrow_mut() = None;
            });
        });
    }
}

#[cfg(not(windows))]
mod win_impl {
    use tokio::sync::oneshot;

    use crate::state::AppState;

    pub fn open_url_in_browser(_url: &str) {}

    pub fn spawn_tray_thread(
        _state: AppState,
        _admin_url: String,
        _shutdown_tx: oneshot::Sender<()>,
    ) {
    }
}

pub use win_impl::{open_url_in_browser, spawn_tray_thread};
