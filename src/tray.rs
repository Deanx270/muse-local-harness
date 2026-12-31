#[cfg(windows)]
mod win_impl {
    use std::cell::RefCell;
    use std::ffi::OsStr;
    use std::mem::{size_of, zeroed};
    use std::os::windows::ffi::OsStrExt;
    use std::ptr::{null, null_mut};

    use serde_json::json;
    use tokio::sync::oneshot;
    use windows_sys::Win32::Foundation::{COLORREF, HWND, LPARAM, LRESULT, POINT, RECT, WPARAM};
    use windows_sys::Win32::Graphics::Gdi::{
        BeginPaint, CreateFontW, CreateRoundRectRgn, CreateSolidBrush, DeleteObject, DrawTextW,
        EndPaint, FillRect, FrameRgn, GetDC, GetDeviceCaps, ReleaseDC, SelectObject, SetBkMode,
        SetTextColor, SetWindowRgn, CLEARTYPE_QUALITY, CLIP_DEFAULT_PRECIS, DEFAULT_CHARSET,
        DEFAULT_PITCH, DT_CENTER, DT_LEFT, DT_NOPREFIX, DT_SINGLELINE, DT_VCENTER, FF_DONTCARE,
        FW_NORMAL, FW_SEMIBOLD, HFONT, LOGPIXELSY, OUT_DEFAULT_PRECIS, PAINTSTRUCT, TRANSPARENT,
    };
    use windows_sys::Win32::System::LibraryLoader::GetModuleHandleW;
    use windows_sys::Win32::System::Registry::{RegGetValueW, HKEY_CURRENT_USER, RRF_RT_REG_DWORD};
    use windows_sys::Win32::UI::Shell::{
        ShellExecuteW, Shell_NotifyIconW, NIF_ICON, NIF_MESSAGE, NIF_TIP, NIM_ADD, NIM_DELETE,
        NIM_MODIFY, NOTIFYICONDATAW,
    };
    use windows_sys::Win32::UI::WindowsAndMessaging::{
        AppendMenuW, CreateIconFromResourceEx, CreatePopupMenu, CreateWindowExW, DefWindowProcW,
        DestroyIcon, DestroyMenu, DestroyWindow, DispatchMessageW, DrawIconEx, GetClientRect,
        GetCursorPos, GetMessageW, GetSystemMetrics, KillTimer, LoadCursorW, LoadIconW,
        PostMessageW, PostQuitMessage, RegisterClassW, SetForegroundWindow,
        SetLayeredWindowAttributes, SetTimer, ShowWindow, SystemParametersInfoW, TrackPopupMenu,
        TranslateMessage, DI_NORMAL, HICON, IDC_ARROW, IDC_HAND, IDI_APPLICATION, LWA_ALPHA,
        MF_CHECKED, MF_SEPARATOR, MF_STRING, MF_UNCHECKED, MSG, SM_CXSMICON, SM_CYSMICON,
        SPI_GETWORKAREA, SW_SHOWNOACTIVATE, SW_SHOWNORMAL, TPM_NONOTIFY, TPM_RETURNCMD,
        TPM_RIGHTBUTTON, WM_COMMAND, WM_DESTROY, WM_ERASEBKGND, WM_LBUTTONDBLCLK, WM_LBUTTONUP,
        WM_PAINT, WM_RBUTTONUP, WM_TIMER, WM_USER, WNDCLASSW, WS_EX_LAYERED, WS_EX_NOACTIVATE,
        WS_EX_TOOLWINDOW, WS_EX_TOPMOST, WS_POPUP,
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

    const TIMER_FADE_IN: usize = 1;
    const TIMER_HOLD: usize = 2;
    const TIMER_FADE_OUT: usize = 3;

    const fn rgb(r: u8, g: u8, b: u8) -> COLORREF {
        (r as u32) | ((g as u32) << 8) | ((b as u32) << 16)
    }

    struct PopupContext {
        hwnd: HWND,
        admin_url: String,
        icon: HICON,
        owns_icon: bool,
        title_font: HFONT,
        body_font: HFONT,
        hint_font: HFONT,
        scale: f32,
        light_mode: bool,
        alpha: u8,
        close_rect: RECT,
    }

    thread_local! {
        static TRAY_CTX: RefCell<Option<TrayContext>> = const { RefCell::new(None) };
        static POPUP_CTX: RefCell<Option<PopupContext>> = const { RefCell::new(None) };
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

    fn system_uses_light_theme() -> bool {
        let subkey = to_wide("Software\\Microsoft\\Windows\\CurrentVersion\\Themes\\Personalize");
        let value = to_wide("SystemUsesLightTheme");
        let mut data: u32 = 1;
        let mut size = size_of::<u32>() as u32;
        let status = unsafe {
            RegGetValueW(
                HKEY_CURRENT_USER,
                subkey.as_ptr(),
                value.as_ptr(),
                RRF_RT_REG_DWORD,
                null_mut(),
                (&mut data as *mut u32).cast(),
                &mut size,
            )
        };
        if status == 0 {
            data != 0
        } else {
            true
        }
    }

    fn scale_px(px: i32, scale: f32) -> i32 {
        ((px as f32) * scale).round() as i32
    }

    fn create_ui_font(pt_px: i32, weight: u32) -> HFONT {
        let face = to_wide("Segoe UI");
        unsafe {
            CreateFontW(
                -pt_px,
                0,
                0,
                0,
                weight as i32,
                0,
                0,
                0,
                DEFAULT_CHARSET as u32,
                OUT_DEFAULT_PRECIS as u32,
                CLIP_DEFAULT_PRECIS as u32,
                CLEARTYPE_QUALITY as u32,
                (DEFAULT_PITCH | FF_DONTCARE) as u32,
                face.as_ptr(),
            )
        }
    }

    fn draw_popup_text(hdc: windows_sys::Win32::Graphics::Gdi::HDC, font: HFONT, color: COLORREF, text: &str, rect: &mut RECT, format: u32) {
        let wide = to_wide(text);
        let len = wide.len().saturating_sub(1) as i32;
        unsafe {
            let old = SelectObject(hdc, font as _);
            SetTextColor(hdc, color);
            DrawTextW(hdc, wide.as_ptr(), len, rect, format);
            SelectObject(hdc, old);
        }
    }

    unsafe extern "system" fn popup_wnd_proc(
        hwnd: HWND,
        msg: u32,
        wparam: WPARAM,
        lparam: LPARAM,
    ) -> LRESULT {
        match msg {
            WM_ERASEBKGND => 1,
            WM_PAINT => {
                let mut ps: PAINTSTRUCT = zeroed();
                let hdc = BeginPaint(hwnd, &mut ps);
                POPUP_CTX.with(|cell| {
                    if let Some(ctx) = cell.borrow().as_ref() {
                        let mut rc: RECT = zeroed();
                        GetClientRect(hwnd, &mut rc);
                        let (bg, border, title_fg, body_fg, hint_fg) = if ctx.light_mode {
                            (
                                rgb(255, 255, 255),
                                rgb(208, 215, 222),
                                rgb(17, 24, 39),
                                rgb(75, 85, 99),
                                rgb(107, 114, 128),
                            )
                        } else {
                            (
                                rgb(31, 33, 40),
                                rgb(58, 62, 74),
                                rgb(243, 244, 246),
                                rgb(201, 205, 214),
                                rgb(154, 161, 174),
                            )
                        };

                        let bg_brush = CreateSolidBrush(bg);
                        FillRect(hdc, &rc, bg_brush);
                        DeleteObject(bg_brush as _);

                        let s = ctx.scale;
                        let radius = scale_px(12, s) * 2;
                        let frame_rgn = CreateRoundRectRgn(0, 0, rc.right, rc.bottom, radius, radius);
                        let border_brush = CreateSolidBrush(border);
                        FrameRgn(hdc, frame_rgn, border_brush, 1, 1);
                        DeleteObject(border_brush as _);
                        DeleteObject(frame_rgn as _);

                        let icon_sz = scale_px(36, s);
                        let icon_x = scale_px(16, s);
                        let icon_y = (rc.bottom - icon_sz) / 2;
                        if !ctx.icon.is_null() {
                            DrawIconEx(hdc, icon_x, icon_y, ctx.icon, icon_sz, icon_sz, 0, null_mut(), DI_NORMAL);
                        }

                        SetBkMode(hdc, TRANSPARENT as i32);
                        let text_left = scale_px(64, s);
                        let text_right = rc.right - scale_px(34, s);
                        let base_fmt = DT_LEFT | DT_SINGLELINE | DT_NOPREFIX;

                        let mut title_rc = RECT {
                            left: text_left,
                            top: scale_px(14, s),
                            right: text_right,
                            bottom: scale_px(34, s),
                        };
                        draw_popup_text(
                            hdc,
                            ctx.title_font,
                            title_fg,
                            "Muse Local Harness is running",
                            &mut title_rc,
                            base_fmt,
                        );

                        let mut body_rc = RECT {
                            left: text_left,
                            top: scale_px(36, s),
                            right: text_right,
                            bottom: scale_px(54, s),
                        };
                        draw_popup_text(
                            hdc,
                            ctx.body_font,
                            body_fg,
                            "Click here to open the dashboard",
                            &mut body_rc,
                            base_fmt,
                        );

                        let mut hint_rc = RECT {
                            left: text_left,
                            top: scale_px(54, s),
                            right: text_right,
                            bottom: scale_px(72, s),
                        };
                        draw_popup_text(
                            hdc,
                            ctx.hint_font,
                            hint_fg,
                            "Orange M in System Tray (^ if hidden)",
                            &mut hint_rc,
                            base_fmt,
                        );

                        let mut close_rc = ctx.close_rect;
                        draw_popup_text(
                            hdc,
                            ctx.body_font,
                            hint_fg,
                            "\u{00D7}",
                            &mut close_rc,
                            DT_CENTER | DT_VCENTER | DT_SINGLELINE | DT_NOPREFIX,
                        );
                    }
                });
                EndPaint(hwnd, &ps);
                0
            }
            WM_TIMER => {
                let mut should_destroy = false;
                let mut start_hold = false;
                let mut start_fade_out = false;
                let mut next_alpha: Option<u8> = None;

                POPUP_CTX.with(|cell| {
                    if let Some(ctx) = cell.borrow_mut().as_mut() {
                        match wparam {
                            TIMER_FADE_IN => {
                                let a = ctx.alpha.saturating_add(45);
                                ctx.alpha = a.min(250);
                                next_alpha = Some(ctx.alpha);
                                if ctx.alpha >= 250 {
                                    start_hold = true;
                                }
                            }
                            TIMER_HOLD => {
                                start_fade_out = true;
                            }
                            TIMER_FADE_OUT => {
                                if ctx.alpha <= 25 {
                                    ctx.alpha = 0;
                                    should_destroy = true;
                                } else {
                                    ctx.alpha -= 25;
                                    next_alpha = Some(ctx.alpha);
                                }
                            }
                            _ => {}
                        }
                    }
                });

                if let Some(alpha) = next_alpha {
                    SetLayeredWindowAttributes(hwnd, 0, alpha, LWA_ALPHA);
                }
                if start_hold {
                    KillTimer(hwnd, TIMER_FADE_IN);
                    SetTimer(hwnd, TIMER_HOLD, 5000, None);
                }
                if start_fade_out {
                    KillTimer(hwnd, TIMER_HOLD);
                    SetTimer(hwnd, TIMER_FADE_OUT, 25, None);
                }
                if should_destroy {
                    KillTimer(hwnd, TIMER_FADE_OUT);
                    DestroyWindow(hwnd);
                }
                0
            }
            WM_LBUTTONUP => {
                let x = (lparam & 0xFFFF) as i16 as i32;
                let y = ((lparam >> 16) & 0xFFFF) as i16 as i32;
                let open_target = POPUP_CTX.with(|cell| {
                    cell.borrow().as_ref().and_then(|ctx| {
                        let cr = ctx.close_rect;
                        let hit_close = x >= cr.left && x <= cr.right && y >= cr.top && y <= cr.bottom;
                        if hit_close {
                            None
                        } else {
                            Some(ctx.admin_url.clone())
                        }
                    })
                });
                if let Some(url) = open_target {
                    open_url_in_browser(&url);
                }
                DestroyWindow(hwnd);
                0
            }
            WM_DESTROY => {
                KillTimer(hwnd, TIMER_FADE_IN);
                KillTimer(hwnd, TIMER_HOLD);
                KillTimer(hwnd, TIMER_FADE_OUT);
                POPUP_CTX.with(|cell| {
                    if let Some(ctx) = cell.borrow_mut().take() {
                        if !ctx.title_font.is_null() {
                            DeleteObject(ctx.title_font as _);
                        }
                        if !ctx.body_font.is_null() {
                            DeleteObject(ctx.body_font as _);
                        }
                        if !ctx.hint_font.is_null() {
                            DeleteObject(ctx.hint_font as _);
                        }
                        if ctx.owns_icon && !ctx.icon.is_null() {
                            DestroyIcon(ctx.icon);
                        }
                    }
                });
                0
            }
            _ => DefWindowProcW(hwnd, msg, wparam, lparam),
        }
    }

    fn show_startup_popup(hinstance: *mut core::ffi::c_void, admin_url: &str, fallback_icon: HICON) {
        unsafe {
            let class_name = to_wide("MuseLocalHarnessPopupClass");
            let wc = WNDCLASSW {
                style: 0,
                lpfnWndProc: Some(popup_wnd_proc),
                cbClsExtra: 0,
                cbWndExtra: 0,
                hInstance: hinstance,
                hIcon: null_mut(),
                hCursor: LoadCursorW(null_mut(), IDC_HAND),
                hbrBackground: null_mut(),
                lpszMenuName: null(),
                lpszClassName: class_name.as_ptr(),
            };
            RegisterClassW(&wc);

            let screen_dc = GetDC(null_mut());
            let dpi = if !screen_dc.is_null() {
                let d = GetDeviceCaps(screen_dc, LOGPIXELSY as i32);
                ReleaseDC(null_mut(), screen_dc);
                if d > 0 { d } else { 96 }
            } else {
                96
            };
            let scale = (dpi as f32) / 96.0;

            let width = scale_px(340, scale);
            let height = scale_px(84, scale);
            let margin = scale_px(12, scale);

            let mut work: RECT = zeroed();
            let got_work = SystemParametersInfoW(
                SPI_GETWORKAREA,
                0,
                (&mut work as *mut RECT).cast(),
                0,
            );
            let (x, y) = if got_work != 0 {
                (work.right - width - margin, work.bottom - height - margin)
            } else {
                (margin, margin)
            };

            let title = to_wide("Muse Local Harness");
            let hwnd = CreateWindowExW(
                WS_EX_TOPMOST | WS_EX_TOOLWINDOW | WS_EX_NOACTIVATE | WS_EX_LAYERED,
                class_name.as_ptr(),
                title.as_ptr(),
                WS_POPUP,
                x,
                y,
                width,
                height,
                null_mut(),
                null_mut(),
                hinstance,
                null(),
            );
            if hwnd.is_null() {
                tracing::warn!("Failed to create startup popup window");
                return;
            }

            let radius = scale_px(12, scale) * 2;
            let rgn = CreateRoundRectRgn(0, 0, width + 1, height + 1, radius, radius);
            if !rgn.is_null() {
                SetWindowRgn(hwnd, rgn, 1);
            }

            let icon_sz = scale_px(36, scale);
            let custom_icon = CreateIconFromResourceEx(
                TRAY_ICON_PNG.as_ptr(),
                TRAY_ICON_PNG.len() as u32,
                1,
                0x0003_0000,
                icon_sz,
                icon_sz,
                0,
            );
            let owns_icon = !custom_icon.is_null();
            let icon = if owns_icon { custom_icon } else { fallback_icon };

            let close_rect = RECT {
                left: width - scale_px(30, scale),
                top: scale_px(8, scale),
                right: width - scale_px(8, scale),
                bottom: scale_px(30, scale),
            };

            POPUP_CTX.with(|cell| {
                *cell.borrow_mut() = Some(PopupContext {
                    hwnd,
                    admin_url: admin_url.to_string(),
                    icon,
                    owns_icon,
                    title_font: create_ui_font(scale_px(14, scale), FW_SEMIBOLD),
                    body_font: create_ui_font(scale_px(12, scale), FW_NORMAL),
                    hint_font: create_ui_font(scale_px(11, scale), FW_NORMAL),
                    scale,
                    light_mode: system_uses_light_theme(),
                    alpha: 0,
                    close_rect,
                });
            });

            SetLayeredWindowAttributes(hwnd, 0, 0, LWA_ALPHA);
            ShowWindow(hwnd, SW_SHOWNOACTIVATE);
            SetTimer(hwnd, TIMER_FADE_IN, 16, None);
        }
    }

    fn close_startup_popup() {
        let maybe_hwnd = POPUP_CTX.with(|cell| cell.borrow().as_ref().map(|ctx| ctx.hwnd));
        if let Some(hwnd) = maybe_hwnd {
            unsafe {
                DestroyWindow(hwnd);
            }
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
                close_startup_popup();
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
                if ev == WM_LBUTTONDBLCLK {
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
            show_startup_popup(hinstance, &admin_url, hicon);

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

            close_startup_popup();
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
