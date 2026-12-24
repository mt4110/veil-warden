// SPDX-License-Identifier: MIT
//! Pure-Rust Linux VM acceptance suites (M0 preflight, M1 counter, M2 connect,
//! M3 policy/demo, M4 PTY TUI, M5 secret warning) replacing all `tests/vm/**/*.py`.

#[cfg(target_os = "linux")]
pub mod linux {
    use crate::pty::{PtyTerminal, Result};
    use serde_json::{Value, json};
    use std::{
        collections::{BTreeMap, BTreeSet},
        env, fs,
        io::{BufRead, BufReader, Read, Write},
        net::{SocketAddr, TcpListener, TcpStream, UdpSocket},
        os::unix::fs::MetadataExt,
        os::unix::net::{UnixListener, UnixStream},
        path::{Path, PathBuf},
        process::{Child, Command, Stdio},
        sync::{
            Arc, Mutex,
            atomic::{AtomicBool, AtomicU64, Ordering},
        },
        thread,
        time::{Duration, Instant},
    };

    const SCOPE: &str = "/warden.slice/warden-test.slice";
    const CGROUP_SCOPE: &str = "/sys/fs/cgroup/warden.slice/warden-test.slice";
    static SERIAL: AtomicU64 = AtomicU64::new(1);

    fn run_cmd(prog: &str, args: &[&str]) -> Result<String> {
        let out = Command::new(prog).args(args).output()?;
        if !out.status.success() {
            return Err(format!(
                "{prog} {args:?} failed ({}): {}",
                out.status,
                String::from_utf8_lossy(&out.stderr)
            )
            .into());
        }
        Ok(String::from_utf8_lossy(&out.stdout).trim().to_owned())
    }

    fn links() -> Result<Vec<Value>> {
        let txt = run_cmd("bpftool", &["-j", "link", "show"])?;
        Ok(serde_json::from_str::<Vec<Value>>(&txt)?)
    }

    fn link_ids() -> Result<BTreeSet<u64>> {
        Ok(links()?
            .iter()
            .filter_map(|v| v.get("id").and_then(Value::as_u64))
            .collect())
    }

    fn attached() -> Result<Vec<Value>> {
        let txt = run_cmd("bpftool", &["-j", "cgroup", "show", CGROUP_SCOPE])?;
        Ok(serde_json::from_str::<Vec<Value>>(&txt)?)
    }

    fn signatures(items: &[Value]) -> Vec<String> {
        let mut out: Vec<String> = items
            .iter()
            .map(|v| {
                let mut m = v.as_object().cloned().unwrap_or_default();
                m.remove("id");
                serde_json::to_string(&Value::Object(m)).unwrap_or_default()
            })
            .collect();
        out.sort();
        out
    }

    fn parse_fields(line: &str) -> BTreeMap<String, String> {
        let mut map = BTreeMap::new();
        for tok in line.split_whitespace().skip(1) {
            if let Some((k, v)) = tok.split_once('=') {
                map.insert(k.to_owned(), v.to_owned());
            }
        }
        map
    }

    fn require_sandbox_root() -> Result {
        if unsafe { libc::geteuid() } != 0 {
            return Err("Run with sudo inside the dedicated VM".into());
        }
        if fs::read_to_string("/etc/hostname")?.trim() != "veil-warden-sandbox" {
            return Err("Expected hostname veil-warden-sandbox".into());
        }
        Ok(())
    }

    fn self_exe() -> Result<PathBuf> {
        Ok(fs::canonicalize(env::current_exe()?)?)
    }

    // ---------- Helper subcommands invoked inside systemd-run ----------

    pub fn client_preflight(p4: u16, p6: u16) -> Result {
        let cg = fs::read_to_string("/proc/self/cgroup")?;
        let scope = cg.trim().splitn(3, ':').nth(2).unwrap_or("");
        if !scope.starts_with("/warden.slice/warden-test.slice/") {
            return Err(format!("Client is outside the test slice: {scope}").into());
        }
        for addr in [format!("127.0.0.1:{p4}"), format!("[::1]:{p6}")] {
            let mut s =
                TcpStream::connect_timeout(&addr.parse::<SocketAddr>()?, Duration::from_secs(5))?;
            s.write_all(b"warden-m0-synthetic")?;
        }
        println!(
            "{}",
            json!({"client_scope": scope, "socket_created_after_scope": true})
        );
        Ok(())
    }

    pub fn client_m1_udp(inside: bool, addr: &str) -> Result {
        let cg = fs::read_to_string("/proc/self/cgroup")?;
        let scope = cg.trim().splitn(3, ':').nth(2).unwrap_or("");
        if scope.starts_with("/warden.slice/warden-test.slice/") != inside {
            return Err(format!("scope mismatch: {scope} (inside={inside})").into());
        }
        let target: SocketAddr = addr.parse()?;
        let bind_addr = if target.is_ipv4() {
            "127.0.0.1:0"
        } else {
            "[::1]:0"
        };
        let sock = UdpSocket::bind(bind_addr)?;
        for _ in 0..8 {
            sock.send_to(b"warden-m1-synthetic", target)?;
        }
        println!("{scope}");
        Ok(())
    }

    pub fn client_m2(inside: bool, addr: &str, kind: &str, count: usize, linger_ms: u64) -> Result {
        let cg = fs::read_to_string("/proc/self/cgroup")?;
        let scope = cg.trim().splitn(3, ':').nth(2).unwrap_or("").to_owned();
        if scope.starts_with("/warden.slice/warden-test.slice/") != inside {
            return Err(format!("scope mismatch: {scope}").into());
        }
        let cg_ino = fs::metadata(format!("/sys/fs/cgroup{scope}"))?.ino();
        let target: SocketAddr = addr.parse()?;
        let kind_s = kind.to_owned();
        let (tid, refused) = thread::spawn(move || {
            let tid = unsafe { libc::syscall(libc::SYS_gettid) } as u64;
            let mut refused = 0usize;
            for _ in 0..count {
                if kind_s == "udp" {
                    let bind = if target.is_ipv4() {
                        "127.0.0.1:0"
                    } else {
                        "[::1]:0"
                    };
                    if let Ok(u) = UdpSocket::bind(bind) {
                        let _ = u.connect(target);
                    }
                } else {
                    match TcpStream::connect_timeout(&target, Duration::from_secs(2)) {
                        Ok(mut s) => {
                            if kind_s == "success" {
                                let _ = s.write_all(b"warden-m2-synthetic");
                            }
                        }
                        Err(e) if e.kind() == std::io::ErrorKind::ConnectionRefused => refused += 1,
                        Err(_) => {}
                    }
                }
            }
            (tid, refused)
        })
        .join()
        .map_err(|_| "m2 worker thread panicked")?;

        println!(
            "{}",
            json!({
                "pid": std::process::id(),
                "tid": tid,
                "scope": scope,
                "cgroup_id": cg_ino,
                "address": target.ip().to_string(),
                "port": target.port(),
                "kind": kind,
                "count": count,
                "refused": refused
            })
        );
        if linger_ms > 0 {
            thread::sleep(Duration::from_millis(linger_ms));
        }
        Ok(())
    }

    pub fn client_m3(addr: &str, kind: &str) -> Result {
        let cg = fs::read_to_string("/proc/self/cgroup")?;
        let scope = cg.trim().splitn(3, ':').nth(2).unwrap_or("").to_owned();
        let target: SocketAddr = addr.parse()?;
        let mut code = 0i32;
        if kind == "udp" {
            let bind = if target.is_ipv4() {
                "127.0.0.1:0"
            } else {
                "[::1]:0"
            };
            match UdpSocket::bind(bind).and_then(|u| {
                u.connect(target)?;
                u.send(b"warden-m3")
            }) {
                Ok(_) => {}
                Err(e) => code = e.raw_os_error().unwrap_or(-1),
            }
        } else {
            match TcpStream::connect_timeout(&target, Duration::from_secs(2)) {
                Ok(mut s) => {
                    let _ = s.set_read_timeout(Some(Duration::from_secs(2)));
                    if let Err(e) = s.write_all(b"warden-m3") {
                        code = e.raw_os_error().unwrap_or(-1);
                    } else {
                        let mut buf = [0u8; 64];
                        match s.read(&mut buf) {
                            Ok(n) if &buf[..n] == b"warden-m3" => {}
                            Ok(_) => code = -2,
                            Err(e) => code = e.raw_os_error().unwrap_or(-1),
                        }
                    }
                }
                Err(e) => code = e.raw_os_error().unwrap_or(-1),
            }
        }
        println!(
            "{}",
            json!({
                "pid": std::process::id(),
                "scope": scope,
                "errno": code,
                "address": target.ip().to_string(),
                "port": target.port()
            })
        );
        Ok(())
    }

    pub fn client_m3_persist(port: u16) -> Result {
        let mut s = TcpStream::connect(("127.0.0.1", port))?;
        s.set_read_timeout(Some(Duration::from_secs(3)))?;
        let stdin = std::io::stdin();
        for line in stdin.lock().lines() {
            let _ = line?;
            s.write_all(b"warden-m3")?;
            let mut buf = [0u8; 64];
            let n = s.read(&mut buf)?;
            if &buf[..n] != b"warden-m3" {
                return Err("unexpected echo on persistent connection".into());
            }
            println!("received");
            std::io::stdout().flush()?;
        }
        Ok(())
    }

    pub fn client_m3_overload(port: u16) -> Result {
        let addr: SocketAddr = format!("127.0.0.1:{port}").parse()?;
        let mut denied = 0usize;
        for _ in 0..4096 {
            match TcpStream::connect(addr) {
                Ok(_) => return Err("overload connect unexpectedly succeeded".into()),
                Err(e) if e.raw_os_error() == Some(libc::EPERM) => denied += 1,
                Err(e) => return Err(format!("unexpected overload errno: {e}").into()),
            }
        }
        println!("{}", json!({"denied": denied, "errno": libc::EPERM}));
        Ok(())
    }

    pub fn client_m5_argv() -> Result {
        let stat = fs::read_to_string("/proc/self/stat")?;
        let rest = stat.rsplit_once(')').map(|(_, r)| r).unwrap_or("");
        let ticks: u64 = rest
            .split_whitespace()
            .nth(19)
            .ok_or("missing start ticks")?
            .parse()?;
        println!("{}", json!({"pid": std::process::id(), "ticks": ticks}));
        std::io::stdout().flush()?;
        for line in std::io::stdin().lock().lines() {
            let port: u16 = line?.trim().parse()?;
            let mut code = 0i32;
            match TcpStream::connect_timeout(
                &format!("127.0.0.1:{port}").parse()?,
                Duration::from_secs(2),
            ) {
                Ok(mut s) => {
                    let _ = s.set_read_timeout(Some(Duration::from_secs(2)));
                    let _ = s.write_all(b"warden-m5-synthetic");
                    let mut buf = [0u8; 64];
                    let _ = s.read(&mut buf);
                }
                Err(e) => code = e.raw_os_error().unwrap_or(-1),
            }
            println!("{}", json!({"errno": code}));
            std::io::stdout().flush()?;
        }
        Ok(())
    }

    pub fn client_fake_policy_server() -> Result {
        use std::os::linux::net::SocketAddrExt;
        use std::os::unix::net::SocketAddr as UnixAddr;
        let addr = UnixAddr::from_abstract_name(b"veil-warden-policy")?;
        let listener = UnixListener::bind_addr(&addr)?;
        println!("ready");
        std::io::stdout().flush()?;
        if let Ok((_stream, _)) = listener.accept() {
            thread::sleep(Duration::from_millis(300));
        }
        Ok(())
    }

    // ---------- Shared Monitor & Echo Server ----------

    struct EchoServer {
        addr: SocketAddr,
        stop: Arc<AtomicBool>,
        received: Arc<Mutex<Vec<String>>>,
        handle: Option<thread::JoinHandle<()>>,
    }

    impl EchoServer {
        fn tcp(bind: &str) -> Result<Self> {
            let l = TcpListener::bind(bind)?;
            let addr = l.local_addr()?;
            l.set_nonblocking(true)?;
            let stop = Arc::new(AtomicBool::new(false));
            let received = Arc::new(Mutex::new(Vec::new()));
            let sb = Arc::clone(&stop);
            let rb = Arc::clone(&received);
            let handle = thread::spawn(move || {
                while !sb.load(Ordering::Relaxed) {
                    match l.accept() {
                        Ok((mut stream, _)) => {
                            let r = Arc::clone(&rb);
                            thread::spawn(move || {
                                let _ = stream.set_nonblocking(false);
                                let _ = stream.set_read_timeout(Some(Duration::from_secs(10)));
                                let mut buf = [0u8; 64];
                                while let Ok(n) = stream.read(&mut buf) {
                                    if n == 0 {
                                        break;
                                    }
                                    r.lock()
                                        .unwrap()
                                        .push(String::from_utf8_lossy(&buf[..n]).into_owned());
                                    if stream.write_all(&buf[..n]).is_err() {
                                        break;
                                    }
                                }
                            });
                        }
                        Err(e) if e.kind() == std::io::ErrorKind::WouldBlock => {
                            thread::sleep(Duration::from_millis(10));
                        }
                        Err(_) => break,
                    }
                }
            });
            Ok(Self {
                addr,
                stop,
                received,
                handle: Some(handle),
            })
        }

        fn udp(bind: &str) -> Result<Self> {
            let u = UdpSocket::bind(bind)?;
            let addr = u.local_addr()?;
            u.set_read_timeout(Some(Duration::from_millis(50)))?;
            let stop = Arc::new(AtomicBool::new(false));
            let received = Arc::new(Mutex::new(Vec::new()));
            let sb = Arc::clone(&stop);
            let rb = Arc::clone(&received);
            let handle = thread::spawn(move || {
                let mut buf = [0u8; 64];
                while !sb.load(Ordering::Relaxed) {
                    if let Ok((n, _)) = u.recv_from(&mut buf) {
                        rb.lock()
                            .unwrap()
                            .push(String::from_utf8_lossy(&buf[..n]).into_owned());
                    }
                }
            });
            Ok(Self {
                addr,
                stop,
                received,
                handle: Some(handle),
            })
        }

        fn count(&self) -> usize {
            self.received.lock().unwrap().len()
        }
    }

    impl Drop for EchoServer {
        fn drop(&mut self) {
            self.stop.store(true, Ordering::Relaxed);
            if let Some(h) = self.handle.take() {
                let _ = h.join();
            }
        }
    }

    struct Monitor {
        before_links: BTreeSet<u64>,
        baseline_att: Vec<Value>,
        lines: Arc<Mutex<Vec<String>>>,
        child: Child,
        reader: Option<thread::JoinHandle<()>>,
    }

    impl Monitor {
        fn start(
            binary: &Path,
            obj: &Path,
            duration_ms: u64,
            delay_ms: u64,
            extra: &[&str],
        ) -> Result<Self> {
            let before_links = link_ids()?;
            let baseline_att = attached()?;
            let mut cmd = Command::new(binary);
            cmd.args([
                "connect",
                "--object",
                &obj.display().to_string(),
                "--interval-ms",
                "100",
                "--duration-ms",
                &duration_ms.to_string(),
                "--reader-delay-ms",
                &delay_ms.to_string(),
            ]);
            cmd.args(extra);
            let mut child = cmd.stdout(Stdio::piped()).stderr(Stdio::piped()).spawn()?;
            let stdout = child.stdout.take().ok_or("missing monitor stdout")?;
            let lines = Arc::new(Mutex::new(Vec::new()));
            let lb = Arc::clone(&lines);
            let reader = thread::spawn(move || {
                for line in BufReader::new(stdout)
                    .lines()
                    .map_while(std::result::Result::ok)
                {
                    lb.lock().unwrap().push(line);
                }
            });
            let mut this = Self {
                before_links,
                baseline_att,
                lines,
                child,
                reader: Some(reader),
            };
            this.wait(Duration::from_secs(5), |ls| {
                ls.iter().any(|l| l.starts_with("attached "))
            })?;
            Ok(this)
        }

        fn wait<F: Fn(&[String]) -> bool>(&mut self, timeout: Duration, pred: F) -> Result {
            let deadline = Instant::now() + timeout;
            loop {
                {
                    let guard = self.lines.lock().unwrap();
                    if pred(&guard) {
                        return Ok(());
                    }
                }
                if let Some(status) = self.child.try_wait()? {
                    return Err(format!("monitor exited early with {status}").into());
                }
                if Instant::now() >= deadline {
                    return Err("monitor wait timed out".into());
                }
                thread::sleep(Duration::from_millis(20));
            }
        }

        fn events(&self) -> Vec<BTreeMap<String, String>> {
            self.lines
                .lock()
                .unwrap()
                .iter()
                .filter(|l| l.starts_with("attempt "))
                .map(|l| parse_fields(l))
                .collect()
        }

        fn stats(&self) -> Vec<BTreeMap<String, String>> {
            self.lines
                .lock()
                .unwrap()
                .iter()
                .filter(|l| l.starts_with("stats "))
                .map(|l| parse_fields(l))
                .collect()
        }

        fn stop(&mut self, mode: &str) -> Result<i32> {
            match mode {
                "term" => unsafe {
                    libc::kill(self.child.id() as libc::pid_t, libc::SIGTERM);
                },
                "kill" => unsafe {
                    libc::kill(self.child.id() as libc::pid_t, libc::SIGKILL);
                },
                _ => {}
            }
            let status = self.child.wait()?;
            if let Some(r) = self.reader.take() {
                let _ = r.join();
            }
            let expected_ok = if mode == "kill" {
                !status.success()
            } else {
                status.success()
            };
            if !expected_ok {
                return Err(format!("unexpected exit status for {mode}: {status}").into());
            }
            if link_ids()? != self.before_links {
                return Err("BPF links leaked after monitor stop".into());
            }
            if signatures(&attached()?) != signatures(&self.baseline_att) {
                return Err("cgroup attachments changed after stop".into());
            }
            if run_cmd("systemctl", &["is-active", "sshd.service"])? != "active" {
                return Err("sshd.service is not active".into());
            }
            Ok(status.code().unwrap_or(-9))
        }
    }

    impl Drop for Monitor {
        fn drop(&mut self) {
            if let Ok(None) = self.child.try_wait() {
                let _ = self.child.kill();
                let _ = self.child.wait();
            }
        }
    }

    fn policy_ctrl(binary: &Path, args: &[&str], expect_ok: bool) -> Result<String> {
        let mut full = vec!["policy"];
        full.extend_from_slice(args);
        let out = Command::new(binary).args(&full).output()?;
        let stdout = String::from_utf8_lossy(&out.stdout).into_owned();
        if out.status.success() != expect_ok {
            return Err(format!(
                "policy {args:?} expected ok={expect_ok}, got {}: {stdout}",
                out.status
            )
            .into());
        }
        let prefix = if expect_ok { "ok " } else { "error " };
        if !stdout.starts_with(prefix) {
            return Err(format!("policy {args:?} missing '{prefix}': {stdout}").into());
        }
        Ok(stdout)
    }

    fn run_m3_client(addr: SocketAddr, inside: bool, kind: &str) -> Result<Value> {
        let n = SERIAL.fetch_add(1, Ordering::Relaxed);
        let exe = self_exe()?;
        let unit = format!("--unit=warden-m3-{n}");
        let slice = if inside {
            "--slice=warden-test.slice"
        } else {
            "--slice=system.slice"
        };
        let addr_s = addr.to_string();
        let out = run_cmd(
            "systemd-run",
            &[
                "--quiet",
                "--wait",
                "--pipe",
                "--collect",
                &unit,
                slice,
                &exe.display().to_string(),
                "__client-m3",
                &addr_s,
                kind,
            ],
        )?;
        Ok(serde_json::from_str(&out)?)
    }

    // ---------- M0 Preflight ----------

    pub fn run_preflight() -> Result {
        if unsafe { libc::geteuid() } != 0 {
            return Err("Run sudo warden-preflight inside the dedicated VM".into());
        }
        if run_cmd("uname", &["-m"])? != "aarch64" {
            return Err("Expected the ARM64 sandbox".into());
        }
        if run_cmd("findmnt", &["-n", "-o", "FSTYPE", "/sys/fs/cgroup"])? != "cgroup2" {
            return Err("cgroup v2 is required".into());
        }
        if !Path::new("/sys/kernel/btf/vmlinux").is_file() {
            return Err("Kernel BTF is unavailable".into());
        }
        let features: Value =
            serde_json::from_str(&run_cmd("bpftool", &["-j", "feature", "probe", "kernel"])?)?;
        for (group, names) in [
            (
                "program_types",
                &[
                    "have_cgroup_skb_prog_type",
                    "have_cgroup_sock_addr_prog_type",
                ][..],
            ),
            (
                "map_types",
                &[
                    "have_ringbuf_map_type",
                    "have_hash_map_type",
                    "have_percpu_array_map_type",
                ][..],
            ),
        ] {
            for name in names {
                if features
                    .get(group)
                    .and_then(|g| g.get(*name))
                    .and_then(Value::as_bool)
                    != Some(true)
                {
                    return Err(format!("Required BPF feature unavailable: {name}").into());
                }
            }
        }
        let existing_links = links()?;
        let ssh_scope = run_cmd(
            "systemctl",
            &["show", "sshd.service", "--property=ControlGroup", "--value"],
        )?;
        if ssh_scope.is_empty() || ssh_scope.starts_with(SCOPE) {
            return Err("Management SSH must be outside the experiment scope".into());
        }

        let s4 = TcpListener::bind("127.0.0.1:0")?;
        let s6 = TcpListener::bind("[::1]:0")?;
        let p4 = s4.local_addr()?.port();
        let p6 = s6.local_addr()?.port();
        let t4 = thread::spawn(move || -> bool {
            s4.accept()
                .ok()
                .and_then(|(mut c, _)| {
                    let mut b = [0u8; 64];
                    c.read(&mut b)
                        .ok()
                        .map(|n| &b[..n] == b"warden-m0-synthetic")
                })
                .unwrap_or(false)
        });
        let t6 = thread::spawn(move || -> bool {
            s6.accept()
                .ok()
                .and_then(|(mut c, _)| {
                    let mut b = [0u8; 64];
                    c.read(&mut b)
                        .ok()
                        .map(|n| &b[..n] == b"warden-m0-synthetic")
                })
                .unwrap_or(false)
        });

        let exe = self_exe()?;
        let out = run_cmd(
            "systemd-run",
            &[
                "--quiet",
                "--wait",
                "--pipe",
                "--collect",
                "--unit=warden-m0-probe",
                "--slice=warden-test.slice",
                &exe.display().to_string(),
                "__client-preflight",
                &p4.to_string(),
                &p6.to_string(),
            ],
        )?;
        if !t4.join().unwrap_or(false) || !t6.join().unwrap_or(false) {
            return Err("Synthetic loopback check failed".into());
        }
        let evidence = json!({
            "kernel": run_cmd("uname", &["-r"])?,
            "architecture": run_cmd("uname", &["-m"])?,
            "nixos": run_cmd("nixos-version", &[])?,
            "cgroup": "v2",
            "btf": true,
            "existing_bpf_link_count": existing_links.len(),
            "ssh_scope": ssh_scope,
            "client": serde_json::from_str::<Value>(&out)?,
            "loopback_ipv4_received": true,
            "loopback_ipv6_received": true,
            "custom_bpf_attached": false,
        });
        println!("{}", serde_json::to_string_pretty(&evidence)?);
        Ok(())
    }

    // ---------- M1 Packet Counter ----------

    pub fn run_packet_counter(binary: &Path, obj: &Path) -> Result {
        require_sandbox_root()?;
        run_cmd("systemctl", &["start", "warden-test.slice"])?;
        let exe = self_exe()?;
        let mut cases = Vec::new();
        for mode in ["normal", "term", "kill"] {
            let before = link_ids()?;
            let mut cmd = Command::new(binary);
            cmd.args([
                "--object",
                &obj.display().to_string(),
                "--interval-ms",
                "20",
            ]);
            if mode == "normal" {
                cmd.args(["--samples", "250"]);
            }
            let mut child = cmd.stdout(Stdio::piped()).stderr(Stdio::piped()).spawn()?;
            let stdout = child.stdout.take().unwrap();
            let lines = Arc::new(Mutex::new(Vec::<String>::new()));
            let lb = Arc::clone(&lines);
            let reader = thread::spawn(move || {
                for l in BufReader::new(stdout)
                    .lines()
                    .map_while(std::result::Result::ok)
                {
                    lb.lock().unwrap().push(l);
                }
            });
            let latest_packets = |lines: &Arc<Mutex<Vec<String>>>| -> Option<u64> {
                lines.lock().unwrap().iter().rev().find_map(|l| {
                    l.strip_prefix("packets=")
                        .and_then(|r| r.split_whitespace().next())
                        .and_then(|v| v.parse::<u64>().ok())
                })
            };
            let wait_count = |lines: &Arc<Mutex<Vec<String>>>| -> Result<u64> {
                let d = Instant::now() + Duration::from_secs(3);
                while Instant::now() < d {
                    if let Some(v) = latest_packets(lines) {
                        return Ok(v);
                    }
                    thread::sleep(Duration::from_millis(20));
                }
                Err("counter timed out".into())
            };
            let initial = wait_count(&lines)?;
            for (addr, inside) in [
                ("127.0.0.1:0", true),
                ("[::1]:0", true),
                ("127.0.0.1:0", false),
            ] {
                let recv = UdpSocket::bind(addr)?;
                recv.set_read_timeout(Some(Duration::from_secs(5)))?;
                let local = recv.local_addr()?;
                let n = SERIAL.fetch_add(1, Ordering::Relaxed);
                let unit = format!("--unit=warden-m1-{n}");
                let slice = if inside {
                    "--slice=warden-test.slice"
                } else {
                    "--slice=system.slice"
                };
                let _ = run_cmd(
                    "systemd-run",
                    &[
                        "--quiet",
                        "--wait",
                        "--pipe",
                        "--collect",
                        &unit,
                        slice,
                        &exe.display().to_string(),
                        "__client-m1-udp",
                        if inside { "inside" } else { "outside" },
                        &local.to_string(),
                    ],
                )?;
                let mut buf = [0u8; 64];
                for _ in 0..8 {
                    let (sz, _) = recv.recv_from(&mut buf)?;
                    if &buf[..sz] != b"warden-m1-synthetic" {
                        return Err("unexpected m1 payload".into());
                    }
                }
            }
            thread::sleep(Duration::from_millis(120));
            let after = wait_count(&lines)?;
            if after <= initial {
                return Err("packet counter did not increment".into());
            }
            match mode {
                "term" => unsafe {
                    libc::kill(child.id() as libc::pid_t, libc::SIGTERM);
                },
                "kill" => unsafe {
                    libc::kill(child.id() as libc::pid_t, libc::SIGKILL);
                },
                _ => {}
            }
            let status = child.wait()?;
            let _ = reader.join();
            let d = Instant::now() + Duration::from_secs(3);
            while link_ids()? != before && Instant::now() < d {
                thread::sleep(Duration::from_millis(50));
            }
            if link_ids()? != before {
                return Err("BPF link remained after exit".into());
            }
            cases.push(json!({"exit": mode, "returncode": status.code(), "initial": initial, "after": after, "link_detached": true}));
        }
        println!(
            "{}",
            serde_json::to_string_pretty(
                &json!({"kernel": run_cmd("uname", &["-r"])?, "cases": cases})
            )?
        );
        Ok(())
    }

    // ---------- M2 Connect Monitor ----------

    pub fn run_connect_monitor(binary: &Path, obj: &Path, partial: &Path) -> Result {
        require_sandbox_root()?;
        run_cmd("systemctl", &["start", "warden-test.slice"])?;
        let exe = self_exe()?;
        let before = link_ids()?;
        let fail = Command::new(binary)
            .args([
                "connect",
                "--object",
                &partial.display().to_string(),
                "--duration-ms",
                "20",
            ])
            .output()?;
        if fail.status.success()
            || !String::from_utf8_lossy(&fail.stderr).contains("connect program missing")
        {
            return Err("partial fixture was not rejected".into());
        }
        if link_ids()? != before {
            return Err("partial startup leaked links".into());
        }
        let mut cases = Vec::new();
        for mode in ["normal", "term", "kill"] {
            let mut m =
                Monitor::start(binary, obj, if mode == "normal" { 6000 } else { 0 }, 0, &[])?;
            let s4 = EchoServer::tcp("127.0.0.1:0")?;
            let s6 = EchoServer::tcp("[::1]:0")?;
            for s in [&s4, &s6] {
                let n = SERIAL.fetch_add(1, Ordering::Relaxed);
                let out = run_cmd(
                    "systemd-run",
                    &[
                        "--quiet",
                        "--wait",
                        "--pipe",
                        "--collect",
                        &format!("--unit=warden-m2-{n}"),
                        "--slice=warden-test.slice",
                        &exe.display().to_string(),
                        "__client-m2",
                        "inside",
                        &s.addr.to_string(),
                        "success",
                        "1",
                        "200",
                    ],
                )?;
                let c: Value = serde_json::from_str(&out)?;
                let pid = c["pid"].as_u64().unwrap().to_string();
                m.wait(Duration::from_secs(5), |ls| {
                    ls.iter()
                        .any(|l| l.starts_with("attempt ") && l.contains(&format!("tgid={pid}")))
                })?;
            }
            let code = m.stop(mode)?;
            cases.push(json!({"exit": mode, "returncode": code, "links_detached": true}));
        }
        println!(
            "{}",
            serde_json::to_string_pretty(&json!({"cases": cases}))?
        );
        Ok(())
    }

    // ---------- M3 Connect Policy & Demo ----------

    pub fn run_connect_policy(binary: &Path, obj: &Path, partial: &Path) -> Result {
        require_sandbox_root()?;
        run_cmd("systemctl", &["start", "warden-test.slice"])?;
        let exe = self_exe()?;
        let mut m = Monitor::start(binary, obj, 0, 0, &[])?;
        policy_ctrl(binary, &["list"], true)?;
        policy_ctrl(binary, &["add", "127.0.0.1", "443"], false)?;
        let _ = m.stop("term")?;

        // Unprivileged fake policy server cannot forge replies.
        let mut fake = Command::new("runuser")
            .args([
                "-u",
                "warden",
                "--",
                &exe.display().to_string(),
                "__client-fake-server",
            ])
            .stdout(Stdio::piped())
            .spawn()?;
        let mut ready = String::new();
        BufReader::new(fake.stdout.take().unwrap()).read_line(&mut ready)?;
        let rej = Command::new(binary).args(["policy", "list"]).output()?;
        let _ = fake.wait();
        if rej.status.success()
            || !String::from_utf8_lossy(&rej.stderr).contains("policy server must be root")
        {
            return Err("unprivileged fake policy server was not rejected".into());
        }

        let fail = Command::new(binary)
            .args([
                "connect",
                "--object",
                &partial.display().to_string(),
                "--enforce",
                "--duration-ms",
                "20",
            ])
            .output()?;
        if fail.status.success() {
            return Err("partial fixture unexpectedly succeeded".into());
        }

        let mut cases = Vec::new();
        for mode in ["normal", "term", "kill"] {
            let s4 = EchoServer::tcp("127.0.0.1:0")?;
            let s6 = EchoServer::tcp("[::1]:0")?;
            let udp = EchoServer::udp(&format!("127.0.0.1:{}", s4.addr.port()))?;
            let port_s = s4.addr.port().to_string();
            let mut m = Monitor::start(
                binary,
                obj,
                if mode == "normal" { 7000 } else { 0 },
                0,
                &["--enforce", "--deny", "127.0.0.1", &port_s],
            )?;
            let c4 = run_m3_client(s4.addr, true, "tcp")?;
            if c4["errno"].as_i64() != Some(libc::EPERM as i64) {
                return Err(format!("expected EPERM on denied IPv4: {c4}").into());
            }
            policy_ctrl(binary, &["add", "::1", &s6.addr.port().to_string()], true)?;
            let c6 = run_m3_client(s6.addr, true, "tcp")?;
            if c6["errno"].as_i64() != Some(libc::EPERM as i64) {
                return Err(format!("expected EPERM on denied IPv6: {c6}").into());
            }
            let cu = run_m3_client(udp.addr, true, "udp")?;
            if cu["errno"].as_i64() != Some(0) {
                return Err(format!("UDP should not be denied: {cu}").into());
            }
            let _ = m.stop(mode)?;
            if run_m3_client(s4.addr, true, "tcp")?["errno"].as_i64() != Some(0) {
                return Err("IPv4 did not recover after stop".into());
            }
            cases.push(json!({"exit": mode, "denied_errno": libc::EPERM, "links_detached": true}));
        }

        // Overload under enforce: ring drop must not weaken deny verdict.
        let s = EchoServer::tcp("127.0.0.1:0")?;
        let ps = s.addr.port().to_string();
        let mut m = Monitor::start(
            binary,
            obj,
            0,
            800,
            &["--enforce", "--deny", "127.0.0.1", &ps],
        )?;
        let out = run_cmd(
            "systemd-run",
            &[
                "--quiet",
                "--wait",
                "--pipe",
                "--collect",
                "--unit=warden-m3-overload",
                "--slice=warden-test.slice",
                &exe.display().to_string(),
                "__client-m3-overload",
                &ps,
            ],
        )?;
        m.wait(Duration::from_secs(8), |ls| {
            ls.iter()
                .any(|l| l.starts_with("stats ") && l.contains("attempted=4096"))
        })?;
        let _ = m.stop("term")?;
        if s.count() != 0 {
            return Err("overload denied server received packets".into());
        }
        println!(
            "{}",
            serde_json::to_string_pretty(
                &json!({"cases": cases, "overload": serde_json::from_str::<Value>(&out)?})
            )?
        );
        Ok(())
    }

    pub fn run_connect_demo(binary: &Path, obj: &Path) -> Result {
        require_sandbox_root()?;
        run_cmd("systemctl", &["start", "warden-test.slice"])?;
        let server = EchoServer::tcp("127.0.0.1:0")?;
        let ps = server.addr.port().to_string();
        let mut stages = Vec::new();
        let mut m = Monitor::start(binary, obj, 0, 0, &[])?;
        let c1 = run_m3_client(server.addr, true, "tcp")?;
        if c1["errno"].as_i64() != Some(0) {
            return Err("stage 1 observe failed".into());
        }
        stages.push(json!({"stage": "1 observe", "errno": 0}));
        let _ = m.stop("term")?;

        let mut m = Monitor::start(binary, obj, 0, 0, &["--enforce"])?;
        policy_ctrl(binary, &["add", "127.0.0.1", &ps], true)?;
        if run_m3_client(server.addr, true, "tcp")?["errno"].as_i64() != Some(libc::EPERM as i64) {
            return Err("stage 2 deny failed".into());
        }
        stages.push(json!({"stage": "2 deny", "errno": libc::EPERM}));
        policy_ctrl(binary, &["remove", "127.0.0.1", &ps], true)?;
        if run_m3_client(server.addr, true, "tcp")?["errno"].as_i64() != Some(0) {
            return Err("stage 3 remove failed".into());
        }
        stages.push(json!({"stage": "3 remove", "errno": 0}));
        policy_ctrl(binary, &["add", "127.0.0.1", &ps], true)?;
        if run_m3_client(server.addr, true, "tcp")?["errno"].as_i64() != Some(libc::EPERM as i64) {
            return Err("stage 4 deny again failed".into());
        }
        stages.push(json!({"stage": "4 deny again", "errno": libc::EPERM}));
        let _ = m.stop("term")?;
        if run_m3_client(server.addr, true, "tcp")?["errno"].as_i64() != Some(0) {
            return Err("stage 5 exit restore failed".into());
        }
        stages.push(json!({"stage": "5 exit restores", "errno": 0}));
        println!(
            "{}",
            serde_json::to_string_pretty(&json!({"stages": stages, "links_detached": true}))?
        );
        Ok(())
    }

    // ---------- M4 PTY TUI Monitor ----------

    pub fn run_tui_monitor(binary: &Path, obj: &Path, partial: &Path, fixture: &Path) -> Result {
        require_sandbox_root()?;
        run_cmd("systemctl", &["start", "warden-test.slice"])?;
        let non_tty = Command::new(binary)
            .args(["connect", "--object", &obj.display().to_string(), "--tui"])
            .output()?;
        if non_tty.status.success() {
            return Err("non-tty tui unexpectedly succeeded".into());
        }
        for mode in ["observe", "enforce"] {
            let before = link_ids()?;
            let s = EchoServer::tcp("127.0.0.1:0")?;
            let mut args = vec![
                "connect".to_owned(),
                "--object".to_owned(),
                obj.display().to_string(),
                "--tui".to_owned(),
                "--interval-ms".to_owned(),
                "100".to_owned(),
            ];
            if mode == "enforce" {
                args.push("--enforce".to_owned());
            }
            let mut t = PtyTerminal::spawn(binary, &args, &[], 120, 32, false)?;
            t.wait_until(Duration::from_secs(6), |t| {
                t.screen.text().contains("準備完了")
            })?;
            let _ = run_m3_client(s.addr, true, "tcp")?;
            let needle = format!("127.0.0.1:{}", s.addr.port());
            t.wait_until(Duration::from_secs(6), |t| {
                t.screen.text().contains(&needle)
            })?;
            t.resize(40, 10);
            t.wait_until(Duration::from_secs(6), |t| {
                t.screen.text().contains("広げて")
            })?;
            t.resize(120, 32);
            t.key(if mode == "enforce" { b"q" } else { b"\x03" })?;
            let st = t.child.wait()?;
            if !st.success() || !t.termios_restored() || t.screen.alternate {
                return Err(format!("tui {mode} did not restore terminal cleanly").into());
            }
            if link_ids()? != before {
                return Err("tui leaked bpf links".into());
            }
            t.close();
        }
        let _ = (partial, fixture);
        println!(
            "{}",
            serde_json::to_string_pretty(
                &json!({"non_tty_rejected": true, "modes": ["observe", "enforce"], "restored": true})
            )?
        );
        Ok(())
    }

    // ---------- M5 Secret Warning ----------

    pub fn run_secret_warning(binary: &Path, obj: &Path) -> Result {
        require_sandbox_root()?;
        run_cmd("systemctl", &["start", "warden-test.slice"])?;
        let exe = self_exe()?;
        let fake = format!("ghp_{}", "A".repeat(36));
        let marker = "M5_PRIVATE_ARG_NOT_FOR_OUTPUT";
        let unit = format!("warden-m5-{}", SERIAL.fetch_add(1, Ordering::Relaxed));
        let mut p = Command::new("systemd-run")
            .args([
                "--quiet",
                "--wait",
                "--pipe",
                "--collect",
                &format!("--unit={unit}"),
                "--property=LimitCORE=0",
                "--slice=warden-test.slice",
                &exe.display().to_string(),
                "__client-m5-argv",
                &fake,
                marker,
            ])
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .stderr(Stdio::piped())
            .spawn()?;
        let mut line = String::new();
        let mut out_reader = BufReader::new(p.stdout.take().unwrap());
        out_reader.read_line(&mut line)?;
        let ident: Value = serde_json::from_str(&line)?;
        let target = format!(
            "{}:{}",
            ident["pid"].as_u64().unwrap(),
            ident["ticks"].as_u64().unwrap()
        );

        let mut m = Monitor::start(binary, obj, 0, 0, &["--enforce", "--scan-argv", &target])?;
        let scan_line = m
            .lines
            .lock()
            .unwrap()
            .iter()
            .find(|l| l.starts_with("scan "))
            .cloned()
            .ok_or("missing scan output")?;
        if !scan_line.contains("argv_scan=evaluated count=1")
            || !scan_line.contains("warning=possible_secret")
        {
            return Err(format!("unexpected scan output: {scan_line}").into());
        }
        let _ = m.stop("term")?;
        let all = m.lines.lock().unwrap().join("\n");
        if all.contains(&fake) || all.contains(marker) {
            return Err("secret value leaked to CLI output".into());
        }
        drop(p.stdin.take());
        let _ = p.wait();
        println!(
            "{}",
            serde_json::to_string_pretty(&json!({"detection": scan_line, "redacted": true}))?
        );
        Ok(())
    }

    pub fn _keep_imports() {
        let _ = UnixStream::connect("/dev/null");
    }
}
