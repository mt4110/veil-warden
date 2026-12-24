// SPDX-License-Identifier: MIT
//! Minimal POSIX PTY harness and ANSI screen emulator for TUI acceptance tests.

use std::{
    error::Error,
    ffi::OsStr,
    io,
    os::unix::process::CommandExt,
    path::Path,
    process::{Child, Command, Stdio},
    time::{Duration, Instant},
};
use unicode_width::UnicodeWidthChar;

pub type Result<T = ()> = std::result::Result<T, Box<dyn Error>>;

pub struct Screen {
    pub cols: usize,
    pub rows: usize,
    pub cells: Vec<Vec<Option<char>>>,
    pub x: usize,
    pub y: usize,
    pub alternate: bool,
    buffer: String,
}

impl Screen {
    pub fn new(cols: usize, rows: usize) -> Self {
        let mut s = Self {
            cols,
            rows,
            cells: Vec::new(),
            x: 0,
            y: 0,
            alternate: false,
            buffer: String::new(),
        };
        s.reset(cols, rows);
        s
    }

    pub fn reset(&mut self, cols: usize, rows: usize) {
        self.cols = cols;
        self.rows = rows;
        self.cells = vec![vec![Some(' '); cols]; rows];
        self.x = 0;
        self.y = 0;
    }

    pub fn feed(&mut self, text: &str) {
        self.buffer.push_str(text);
        while !self.buffer.is_empty() {
            if self.buffer.starts_with('\x1b') {
                if self.buffer.len() < 2 {
                    return;
                }
                let bytes = self.buffer.as_bytes();
                if bytes[1] == b'[' {
                    let mut end = None;
                    for (idx, &b) in bytes[2..].iter().enumerate() {
                        if b.is_ascii_alphabetic() || b == b'~' {
                            end = Some(2 + idx);
                            break;
                        }
                        if !(b.is_ascii_digit() || b == b';' || b == b'?') {
                            break;
                        }
                    }
                    let Some(end_idx) = end else {
                        if self.buffer.len() < 30 {
                            return;
                        }
                        self.buffer.remove(0);
                        continue;
                    };
                    let args = self.buffer[2..end_idx].to_owned();
                    let code = bytes[end_idx] as char;
                    self.buffer.drain(..=end_idx);
                    let nums: Vec<usize> = args
                        .trim_start_matches('?')
                        .split(';')
                        .map(|p| p.parse::<usize>().unwrap_or(0))
                        .collect();
                    let n = nums.first().copied().unwrap_or(0).max(1);
                    match code {
                        'H' | 'f' => {
                            self.y = nums.first().copied().unwrap_or(1).saturating_sub(1);
                            self.x = nums.get(1).copied().unwrap_or(1).saturating_sub(1);
                        }
                        'A' => self.y = self.y.saturating_sub(n),
                        'B' => self.y = (self.y + n).min(self.rows.saturating_sub(1)),
                        'C' => self.x = (self.x + n).min(self.cols.saturating_sub(1)),
                        'D' => self.x = self.x.saturating_sub(n),
                        'G' => self.x = n.saturating_sub(1),
                        'J' if nums.first().copied() == Some(2) => self.reset(self.cols, self.rows),
                        'K' if self.y < self.rows => {
                            let mode = nums.first().copied().unwrap_or(0);
                            let start = if mode == 1 || mode == 2 { 0 } else { self.x };
                            let stop = if mode == 0 || mode == 2 {
                                self.cols
                            } else {
                                (self.x + 1).min(self.cols)
                            };
                            for x in start.min(self.cols)..stop.min(self.cols) {
                                self.cells[self.y][x] = Some(' ');
                            }
                        }
                        'h' | 'l' if args == "?1049" => self.alternate = code == 'h',
                        _ => {}
                    }
                    continue;
                }
                self.buffer.drain(..2);
                continue;
            }
            let c = self.buffer.remove(0);
            match c {
                '\r' => self.x = 0,
                '\n' => self.y = (self.y + 1).min(self.rows.saturating_sub(1)),
                '\x08' => self.x = self.x.saturating_sub(1),
                ch if (ch as u32) >= 32 => {
                    let width = UnicodeWidthChar::width(ch).unwrap_or(1).max(1);
                    if self.y < self.rows && self.x < self.cols {
                        if self.cells[self.y][self.x].is_none() && self.x > 0 {
                            self.cells[self.y][self.x - 1] = Some(' ');
                        }
                        if self.x + 1 < self.cols && self.cells[self.y][self.x + 1].is_none() {
                            self.cells[self.y][self.x + 1] = Some(' ');
                        }
                        self.cells[self.y][self.x] = Some(ch);
                        if width == 2 && self.x + 1 < self.cols {
                            self.cells[self.y][self.x + 1] = None;
                        }
                    }
                    self.x += width;
                }
                _ => {}
            }
        }
    }

    pub fn text(&self) -> String {
        self.cells
            .iter()
            .map(|row| {
                let s: String = row.iter().flatten().copied().collect();
                s.trim_end().to_owned()
            })
            .collect::<Vec<_>>()
            .join("\n")
    }
}

pub struct PtyTerminal {
    pub master: libc::c_int,
    pub slave: libc::c_int,
    pub original: libc::termios,
    pub screen: Screen,
    pub raw: Vec<u8>,
    pub child: Child,
    pending_utf8: Vec<u8>,
    closed: bool,
}

impl PtyTerminal {
    pub fn spawn<S: AsRef<OsStr>>(
        program: &Path,
        args: &[S],
        envs: &[(&str, &str)],
        cols: u16,
        rows: u16,
        wrap_keepalive: bool,
    ) -> Result<Self> {
        let mut master: libc::c_int = -1;
        let mut slave: libc::c_int = -1;
        let rc = unsafe {
            libc::openpty(
                &mut master,
                &mut slave,
                std::ptr::null_mut(),
                std::ptr::null_mut(),
                std::ptr::null_mut(),
            )
        };
        if rc != 0 {
            return Err(format!("openpty failed: {}", io::Error::last_os_error()).into());
        }

        let mut original: libc::termios = unsafe { std::mem::zeroed() };
        if unsafe { libc::tcgetattr(slave, &mut original) } != 0 {
            unsafe {
                libc::close(master);
                libc::close(slave);
            }
            return Err(format!("tcgetattr failed: {}", io::Error::last_os_error()).into());
        }

        let ws = libc::winsize {
            ws_row: rows,
            ws_col: cols,
            ws_xpixel: 0,
            ws_ypixel: 0,
        };
        let _ = unsafe { libc::ioctl(slave, libc::TIOCSWINSZ, &ws) };

        let slave_in = unsafe { libc::dup(slave) };
        let slave_out = unsafe { libc::dup(slave) };
        let slave_err = unsafe { libc::dup(slave) };
        if slave_in < 0 || slave_out < 0 || slave_err < 0 {
            unsafe {
                libc::close(master);
                libc::close(slave);
            }
            return Err("dup slave fd failed".into());
        }

        let mut cmd = if wrap_keepalive {
            // Keep controlling session open briefly after child exit so macOS tcgetattr
            // on the slave PTY remains valid while verifying terminal restoration.
            let mut c = Command::new("/bin/sh");
            c.arg("-c")
                .arg("\"$@\"; rc=$?; printf 'PREVIEW_EXIT=%d\\n' \"$rc\"; sleep 1; exit \"$rc\"")
                .arg("_")
                .arg(program);
            c.args(args);
            c
        } else {
            let mut c = Command::new(program);
            c.args(args);
            c
        };

        cmd.env("TERM", "xterm-256color").env("LANG", "C.UTF-8");
        for &(k, v) in envs {
            cmd.env(k, v);
        }

        use std::os::unix::io::FromRawFd;
        unsafe {
            cmd.stdin(Stdio::from_raw_fd(slave_in))
                .stdout(Stdio::from_raw_fd(slave_out))
                .stderr(Stdio::from_raw_fd(slave_err));
            cmd.pre_exec(|| {
                if libc::setsid() < 0 {
                    return Err(io::Error::last_os_error());
                }
                #[allow(clippy::useless_conversion)]
                let _ = libc::ioctl(0, libc::TIOCSCTTY.into(), 0);
                Ok(())
            });
        }

        let child = cmd.spawn().inspect_err(|_| unsafe {
            libc::close(master);
            libc::close(slave);
        })?;

        Ok(Self {
            master,
            slave,
            original,
            screen: Screen::new(cols as usize, rows as usize),
            raw: Vec::new(),
            child,
            pending_utf8: Vec::new(),
            closed: false,
        })
    }

    pub fn pump(&mut self, duration: Duration) {
        let deadline = Instant::now() + duration;
        let mut buf = [0u8; 65536];
        loop {
            let remaining = deadline.saturating_duration_since(Instant::now());
            let wait_ms = remaining.as_millis().min(50) as libc::c_int;
            let mut pfd = libc::pollfd {
                fd: self.master,
                events: libc::POLLIN,
                revents: 0,
            };
            let rc = unsafe { libc::poll(&mut pfd, 1, wait_ms) };
            if rc > 0 && (pfd.revents & libc::POLLIN) != 0 {
                let n = unsafe { libc::read(self.master, buf.as_mut_ptr().cast(), buf.len()) };
                if n <= 0 {
                    break;
                }
                let slice = &buf[..n as usize];
                self.raw.extend_from_slice(slice);
                self.pending_utf8.extend_from_slice(slice);
                loop {
                    match std::str::from_utf8(&self.pending_utf8) {
                        Ok(valid) => {
                            self.screen.feed(valid);
                            self.pending_utf8.clear();
                            break;
                        }
                        Err(e) => {
                            let valid_len = e.valid_up_to();
                            if valid_len > 0 {
                                let valid = std::str::from_utf8(&self.pending_utf8[..valid_len])
                                    .unwrap_or("");
                                self.screen.feed(valid);
                                self.pending_utf8.drain(..valid_len);
                            }
                            if let Some(err_len) = e.error_len() {
                                self.pending_utf8.drain(..err_len);
                            } else {
                                break;
                            }
                        }
                    }
                }
            }
            if Instant::now() >= deadline {
                break;
            }
        }
    }

    pub fn wait_until<F: FnMut(&mut Self) -> bool>(
        &mut self,
        timeout: Duration,
        mut pred: F,
    ) -> Result {
        let deadline = Instant::now() + timeout;
        while !pred(self) {
            self.pump(Duration::from_millis(50));
            if Instant::now() > deadline {
                return Err(format!(
                    "PTY timeout (status={:?}):\n{}",
                    self.child.try_wait().ok().flatten(),
                    self.screen.text()
                )
                .into());
            }
        }
        Ok(())
    }

    pub fn key(&mut self, bytes: &[u8]) -> Result {
        let written = unsafe { libc::write(self.master, bytes.as_ptr().cast(), bytes.len()) };
        if written < 0 {
            return Err(format!("pty write failed: {}", io::Error::last_os_error()).into());
        }
        self.pump(Duration::from_millis(80));
        Ok(())
    }

    pub fn resize(&mut self, cols: u16, rows: u16) {
        self.screen.reset(cols as usize, rows as usize);
        let ws = libc::winsize {
            ws_row: rows,
            ws_col: cols,
            ws_xpixel: 0,
            ws_ypixel: 0,
        };
        let _ = unsafe { libc::ioctl(self.slave, libc::TIOCSWINSZ, &ws) };
        let _ = unsafe { libc::kill(self.child.id() as libc::pid_t, libc::SIGWINCH) };
        self.pump(Duration::from_millis(200));
    }

    pub fn termios_restored(&self) -> bool {
        let mut current: libc::termios = unsafe { std::mem::zeroed() };
        if unsafe { libc::tcgetattr(self.slave, &mut current) } != 0 {
            return false;
        }
        current.c_iflag == self.original.c_iflag
            && current.c_oflag == self.original.c_oflag
            && current.c_cflag == self.original.c_cflag
            && current.c_lflag == self.original.c_lflag
            && current.c_cc == self.original.c_cc
    }

    pub fn restore_termios_and_screen(&mut self) {
        let _ = unsafe { libc::tcsetattr(self.slave, libc::TCSANOW, &self.original) };
        let seq = b"\x1b[?1049l\x1b[?25h";
        let _ = unsafe { libc::write(self.slave, seq.as_ptr().cast(), seq.len()) };
        self.pump(Duration::from_millis(100));
    }

    pub fn signal(&self, sig: libc::c_int) {
        let _ = unsafe { libc::kill(self.child.id() as libc::pid_t, sig) };
    }

    pub fn close(&mut self) {
        if self.closed {
            return;
        }
        self.closed = true;
        if let Ok(None) = self.child.try_wait() {
            self.signal(libc::SIGTERM);
            let deadline = Instant::now() + Duration::from_secs(4);
            while Instant::now() < deadline {
                if let Ok(Some(_)) = self.child.try_wait() {
                    break;
                }
                std::thread::sleep(Duration::from_millis(25));
            }
            if let Ok(None) = self.child.try_wait() {
                let _ = self.child.kill();
                let _ = self.child.wait();
            }
        }
        unsafe {
            libc::close(self.master);
            libc::close(self.slave);
        }
    }
}

impl Drop for PtyTerminal {
    fn drop(&mut self) {
        self.close();
    }
}

/// Native dry-run PTY acceptance test (replaces `tests/host/test_dry_run.py`).
pub fn run_test_dry_run(binary: &Path) -> Result {
    let bin = std::fs::canonicalize(binary)?;
    let state = bin
        .parent()
        .unwrap_or(Path::new("."))
        .join(format!("unused-dry-run-state-{}", std::process::id()));
    if state.exists() {
        return Err("unexpected pre-existing dry-run state dir".into());
    }

    for args in [
        vec!["--lang", "ja", "tui", "--dry-run", "-h"],
        vec!["tui", "--help", "--lang", "en"],
    ] {
        let out = Command::new(&bin).args(&args).output()?;
        if !out.status.success() || !String::from_utf8_lossy(&out.stdout).contains("--dry-run") {
            return Err(format!("help check failed for {args:?}").into());
        }
    }
    for args in [
        vec!["tui", "--dry-run"],
        vec!["tui", "--dry-run", "--enforce"],
    ] {
        let out = Command::new(&bin).args(&args).output()?;
        if out.status.success() {
            return Err(format!("non-tty / invalid args {args:?} unexpectedly succeeded").into());
        }
    }

    let state_str = state.display().to_string();
    for (args, exit_key) in [
        (vec![], b"q".as_slice()),
        (vec!["tui", "--dry-run"], b"\x03".as_slice()),
    ] {
        let mut t = PtyTerminal::spawn(
            &bin,
            &args,
            &[("WARDEN_STATE_DIR", &state_str)],
            120,
            32,
            true,
        )?;
        t.wait_until(Duration::from_secs(6), |t| {
            let txt = t.screen.text();
            txt.contains("DRY-RUN") && txt.contains("203.0.113.30:8443")
        })?;
        t.key(b"b")?;
        t.wait_until(Duration::from_secs(6), |t| {
            t.screen.text().contains("確認:")
        })?;
        t.key(b"\x1b")?;
        t.wait_until(Duration::from_secs(6), |t| {
            t.screen.text().contains("取り消しました")
        })?;
        t.key(b"\r")?;
        t.key(b"n")?;
        t.wait_until(Duration::from_secs(6), |t| {
            t.screen.text().contains("試行=4 拒否=0")
        })?;
        t.key(b"b")?;
        t.wait_until(Duration::from_secs(6), |t| {
            t.screen.text().contains("確認:")
        })?;
        t.key(b"\r")?;
        t.wait_until(Duration::from_secs(6), |t| {
            t.screen.text().contains("模擬ルールを追加")
        })?;
        t.key(b"n")?;
        t.wait_until(Duration::from_secs(6), |t| {
            let txt = t.screen.text();
            txt.contains("試行=5 拒否=1") && txt.contains("DENY")
        })?;
        t.key(b"\td")?;
        t.wait_until(Duration::from_secs(6), |t| {
            t.screen.text().contains("解除する")
        })?;
        t.key(b"\r")?;
        t.wait_until(Duration::from_secs(6), |t| {
            t.screen.text().contains("模擬ルールを解除")
        })?;
        t.key(b"n")?;
        t.wait_until(Duration::from_secs(6), |t| {
            t.screen.text().contains("試行=6 拒否=1")
        })?;
        t.resize(40, 10);
        t.wait_until(Duration::from_secs(6), |t| {
            let txt = t.screen.text();
            txt.contains("DRY-RUN") && txt.contains("広げてください")
        })?;
        t.resize(80, 24);
        t.wait_until(Duration::from_secs(6), |t| {
            let txt = t.screen.text();
            txt.contains("DRY-RUN") && txt.contains("203.0.113.30:8443")
        })?;
        t.key(exit_key)?;
        t.wait_until(Duration::from_secs(6), |t| {
            t.screen.text().contains("PREVIEW_EXIT=0")
        })?;
        if t.screen.alternate {
            return Err("alternate screen was not restored".into());
        }
        if !t.termios_restored() {
            return Err("termios raw-mode flags were not restored".into());
        }
        let status = t.child.wait()?;
        if !status.success() {
            return Err(format!("dry-run exited with {status}").into());
        }
        if state.exists() {
            return Err("dry-run entered the VM state/setup path".into());
        }
        t.close();
    }

    println!(
        "{}",
        serde_json::json!({
            "default_and_explicit_preview": true,
            "cancel_deny_retry_remove": true,
            "resize_label_preserved": true,
            "q_ctrl_c_terminal_restored": true,
            "non_tty_and_mixed_enforce_rejected": true,
            "no_vm_state_created": true
        })
    );
    Ok(())
}

/// Records an asciinema v2 cast of the dry-run TUI in a PTY (replaces `tools/record-dry-run.py`).
pub fn run_record_dry_run(binary: &Path, out_cast: &Path) -> Result {
    let bin = std::fs::canonicalize(binary)?;
    if let Some(parent) = out_cast.parent() {
        std::fs::create_dir_all(parent)?;
    }
    let state = out_cast
        .parent()
        .unwrap_or(Path::new("."))
        .join(format!("unused-state-{}", std::process::id()));
    let state_str = state.display().to_string();
    let started = Instant::now();
    let mut events: Vec<serde_json::Value> = Vec::new();
    let mut t = PtyTerminal::spawn(
        &bin,
        &["tui", "--dry-run"],
        &[("WARDEN_STATE_DIR", &state_str)],
        120,
        24,
        true,
    )?;
    let mut last_raw = 0usize;
    let steps: &[(&[u8], &str)] = &[
        (b"", "203.0.113.30:8443"),
        (b"b", "確認:"),
        (b"\r", "模擬ルールを追加"),
        (b"n", "試行=4 拒否=1"),
        (b"\td", "解除する"),
        (b"\r", "模擬ルールを解除"),
        (b"n", "試行=5 拒否=1"),
        (b"q", "PREVIEW_EXIT=0"),
    ];
    for &(input, expect) in steps {
        if !input.is_empty() {
            let dt = (started.elapsed().as_secs_f64() * 10000.0).round() / 10000.0;
            events.push(serde_json::json!([dt, "i", String::from_utf8_lossy(input)]));
            t.key(input)?;
        }
        t.wait_until(Duration::from_secs(6), |t| t.screen.text().contains(expect))?;
        if t.raw.len() > last_raw {
            let chunk = String::from_utf8_lossy(&t.raw[last_raw..]).into_owned();
            last_raw = t.raw.len();
            let dt = (started.elapsed().as_secs_f64() * 10000.0).round() / 10000.0;
            events.push(serde_json::json!([dt, "o", chunk]));
        }
    }
    let _ = t.child.wait();
    t.close();

    let header = serde_json::json!({
        "version": 2,
        "width": 120,
        "height": 24,
        "title": "veil-warden dry-run tutorial"
    });
    let mut body = format!("{header}\n");
    for ev in &events {
        body.push_str(&format!("{ev}\n"));
    }
    std::fs::write(out_cast, body)?;
    println!(
        "{}",
        serde_json::json!({ "cast": out_cast.display().to_string(), "events": events.len() })
    );
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn screen_handles_ansi_and_wide_japanese_chars() {
        let mut s = Screen::new(40, 6);
        s.feed("\x1b[?1049h\x1b[2J\x1b[1;1HDRY-RUN 模擬ルール\r\n試行=4 拒否=1");
        assert!(s.alternate);
        let txt = s.text();
        assert!(txt.contains("DRY-RUN 模擬ルール"));
        assert!(txt.contains("試行=4 拒否=1"));
        s.feed("\x1b[?1049l");
        assert!(!s.alternate);
    }
}
