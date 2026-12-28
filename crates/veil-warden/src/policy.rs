// SPDX-License-Identifier: MIT
use std::net::IpAddr;
use veil_warden_common::{RuleKey, TCP, UDP, rule_key};
pub fn parse_protocol_bytes(proto: &[u8]) -> Result<u8, &'static str> {
    if proto.len() == 3 {
        if (proto[0] == b't' && proto[1] == b'c' && proto[2] == b'p')
            || (proto[0] == b'T' && proto[1] == b'C' && proto[2] == b'P')
        {
            return Ok(TCP);
        }
        if (proto[0] == b'u' && proto[1] == b'd' && proto[2] == b'p')
            || (proto[0] == b'U' && proto[1] == b'D' && proto[2] == b'P')
        {
            return Ok(UDP);
        }
    }
    Err("protocol must be tcp or udp")
}
pub fn parse_protocol(proto: &str) -> Result<u8, Box<dyn std::error::Error>> {
    parse_protocol_bytes(proto.as_bytes()).map_err(Into::into)
}
pub fn protocol_name(k: &RuleKey) -> &'static str {
    if k[19] == UDP { "udp" } else { "tcp" }
}
pub fn protocol_label(k: &RuleKey) -> &'static str {
    if k[19] == UDP { "UDP" } else { "TCP" }
}
pub fn key(ip: &str, port: &str) -> Result<RuleKey, Box<dyn std::error::Error>> {
    key_with_protocol(ip, port, TCP)
}
pub fn key_with_protocol(
    ip: &str,
    port: &str,
    protocol: u8,
) -> Result<RuleKey, Box<dyn std::error::Error>> {
    if protocol != TCP && protocol != UDP {
        return Err("protocol must be tcp or udp".into());
    }
    let ip: IpAddr = ip.parse()?;
    let port: u16 = port.parse()?;
    if port == 0 {
        return Err("port must be 1..65535".into());
    }
    let mut address = [0; 16];
    let family = match ip {
        IpAddr::V4(ip) => {
            address[..4].copy_from_slice(&ip.octets());
            4
        }
        IpAddr::V6(ip) => {
            address = ip.octets();
            6
        }
    };
    Ok(rule_key(address, family, port, protocol))
}
pub fn destination(k: &RuleKey) -> String {
    let port = u16::from_le_bytes([k[16], k[17]]);
    if k[18] == 4 {
        format!("{}:{port}", std::net::Ipv4Addr::new(k[0], k[1], k[2], k[3]))
    } else {
        format!(
            "[{}]:{port}",
            std::net::Ipv6Addr::from(<[u8; 16]>::try_from(&k[..16]).unwrap())
        )
    }
}
pub fn parse_client_args(args: &[String]) -> Result<(bool, &[String]), Box<dyn std::error::Error>> {
    let (allow_any_host, rest) = if args.first().is_some_and(|a| a == "--allow-any-host") {
        (true, &args[1..])
    } else {
        (false, args)
    };
    match rest {
        [op] if op == "list" => {}
        [op, ip, port] if op == "add" || op == "remove" => {
            key(ip, port)?;
        }
        [op, ip, port, proto] if op == "add" || op == "remove" => {
            key_with_protocol(ip, port, parse_protocol(proto)?)?;
        }
        [op, ip, port] if op == "add-udp" || op == "remove-udp" => {
            key_with_protocol(ip, port, UDP)?;
        }
        [op, pairs @ ..] if op == "replace" => {
            if pairs.is_empty()
                || !pairs.len().is_multiple_of(2)
                || pairs.len() / 2 > veil_warden_common::POLICY_CAPACITY as usize
            {
                return Err(
                    "policy replace requires 1..=16 IP PORT pairs (e.g. replace 127.0.0.1 8080)"
                        .into(),
                );
            }
            for chunk in pairs.chunks_exact(2) {
                key(&chunk[0], &chunk[1])?;
            }
        }
        _ => {
            return Err(
                "policy [--allow-any-host] list | add IP PORT [tcp|udp] | remove IP PORT [tcp|udp] | add-udp IP PORT | remove-udp IP PORT | replace IP PORT [IP PORT ...]"
                    .into(),
            );
        }
    }
    Ok((allow_any_host, rest))
}
#[cfg(target_os = "linux")]
pub mod control {
    use super::*;
    use aya::maps::{Array, HashMap, MapData};
    use std::{
        collections::BTreeSet,
        os::linux::net::SocketAddrExt,
        os::unix::net::{SocketAddr, UnixListener, UnixStream},
        time::Duration,
    };
    use tokio::io::{AsyncReadExt, AsyncWriteExt};
    use veil_warden_common::POLICY_CAPACITY;
    const SOCKET: &[u8] = b"veil-warden-policy";
    type Error = Box<dyn std::error::Error>;
    pub struct Controller {
        pub listener: tokio::net::UnixListener,
        banks: [HashMap<MapData, RuleKey, u32>; 2],
        active_bank_map: Array<MapData, u32>,
        active_bank: usize,
        enforce: bool,
        next_id: u32,
    }
    impl Controller {
        pub fn new(
            bank0: HashMap<MapData, RuleKey, u32>,
            bank1: HashMap<MapData, RuleKey, u32>,
            mut active_bank_map: Array<MapData, u32>,
            enforce: bool,
            initial: Vec<RuleKey>,
        ) -> Result<Self, Error> {
            let listener = UnixListener::bind_addr(&SocketAddr::from_abstract_name(SOCKET)?)?;
            listener.set_nonblocking(true)?;
            active_bank_map.set(0, 0, 0)?;
            let mut this = Self {
                listener: tokio::net::UnixListener::from_std(listener)?,
                banks: [bank0, bank1],
                active_bank_map,
                active_bank: 0,
                enforce,
                next_id: 1,
            };
            for k in initial {
                this.add(k)?;
            }
            Ok(this)
        }
        fn validate_rule_key(k: RuleKey) -> Result<(), Error> {
            if (k[19] != TCP && k[19] != UDP)
                || !matches!(k[18], 4 | 6)
                || k[16..18] == [0, 0]
                || (k[18] == 4 && k[4..16] != [0; 12])
            {
                return Err("invalid TCP/UDP destination tuple".into());
            }
            Ok(())
        }
        fn clear_bank(map: &mut HashMap<MapData, RuleKey, u32>) -> Result<(), Error> {
            let keys: Vec<RuleKey> = map.keys().collect::<Result<Vec<_>, _>>()?;
            for k in keys {
                map.remove(&k)?;
            }
            Ok(())
        }
        pub(crate) fn add(&mut self, k: RuleKey) -> Result<u32, Error> {
            if !self.enforce {
                return Err("observe mode cannot change deny rules".into());
            }
            Self::validate_rule_key(k)?;
            let id = self.next_id;
            let next = id.checked_add(1).ok_or("policy ID exhausted")?;
            // BPF_NOEXIST: duplicate keys and capacity errors leave the map unchanged.
            self.banks[self.active_bank].insert(k, id, 1)?;
            self.next_id = next;
            Ok(id)
        }
        pub(crate) fn replace(&mut self, keys: &[RuleKey]) -> Result<Vec<u32>, Error> {
            if !self.enforce {
                return Err("observe mode cannot change deny rules".into());
            }
            if keys.is_empty() || keys.len() > POLICY_CAPACITY as usize {
                return Err("replace requires 1..=16 rules".into());
            }
            let mut unique = BTreeSet::new();
            for &k in keys {
                Self::validate_rule_key(k)?;
                if !unique.insert(k) {
                    return Err("duplicate destination in replace request".into());
                }
            }
            let next_bank = 1 - self.active_bank;
            Self::clear_bank(&mut self.banks[next_bank])?;
            let mut assigned = Vec::with_capacity(keys.len());
            let mut next_id = self.next_id;
            for &k in keys {
                let id = next_id;
                next_id = id.checked_add(1).ok_or("policy ID exhausted")?;
                self.banks[next_bank].insert(k, id, 1)?;
                assigned.push(id);
            }
            // Atomic kernel bank switch: every concurrent connect() observes either
            // the complete previous table or the complete replacement table.
            // Keep the previous bank populated until the next replace() clears it
            // so any in-flight eBPF lookup that read the previous bank index finishes
            // with an intact table (full inter-replace grace period).
            self.active_bank_map.set(0, next_bank as u32, 0)?;
            self.active_bank = next_bank;
            self.next_id = next_id;
            Ok(assigned)
        }
        pub(crate) fn rules(&self) -> Result<Vec<(RuleKey, u32)>, Error> {
            let mut rules = self.banks[self.active_bank]
                .iter()
                .collect::<Result<Vec<_>, _>>()?;
            rules.sort_by_key(|(key, _)| *key);
            Ok(rules)
        }
        pub(crate) fn remove(&mut self, key: RuleKey) -> Result<(), Error> {
            if !self.enforce {
                return Err("observe mode cannot change deny rules".into());
            }
            self.banks[self.active_bank].remove(&key)?;
            Ok(())
        }
        fn list(&self) -> Result<String, Error> {
            let mut rows = Vec::new();
            for item in self.banks[self.active_bank].iter() {
                let (k, id) = item?;
                rows.push(format!(
                    "rule id={id} destination={} protocol={}",
                    destination(&k),
                    protocol_name(&k),
                ));
            }
            rows.sort();
            Ok(format!(
                "mode={} rules={} capacity={}\n{}",
                if self.enforce { "enforce" } else { "observe" },
                rows.len(),
                POLICY_CAPACITY,
                rows.join("\n")
            ))
        }
        fn command(&mut self, request: &str) -> Result<String, Error> {
            let parts: Vec<_> = request.split_whitespace().collect();
            match parts.as_slice() {
                ["list"] => Ok(self.list()?),
                ["add", ip, port] => {
                    let k = key(ip, port)?;
                    let id = self.add(k)?;
                    Ok(format!(
                        "added id={id} destination={} protocol=tcp\n{}",
                        destination(&k),
                        self.list()?
                    ))
                }
                ["add", ip, port, proto] => {
                    let p = parse_protocol(proto)?;
                    let k = key_with_protocol(ip, port, p)?;
                    let id = self.add(k)?;
                    Ok(format!(
                        "added id={id} destination={} protocol={}\n{}",
                        destination(&k),
                        protocol_name(&k),
                        self.list()?
                    ))
                }
                ["add-udp", ip, port] => {
                    let k = key_with_protocol(ip, port, UDP)?;
                    let id = self.add(k)?;
                    Ok(format!(
                        "added id={id} destination={} protocol=udp\n{}",
                        destination(&k),
                        self.list()?
                    ))
                }
                ["remove", ip, port] => {
                    if !self.enforce {
                        return Err("observe mode cannot change deny rules".into());
                    }
                    let k = key(ip, port)?;
                    self.remove(k)?;
                    Ok(format!(
                        "removed destination={} protocol=tcp\n{}",
                        destination(&k),
                        self.list()?
                    ))
                }
                ["remove", ip, port, proto] => {
                    if !self.enforce {
                        return Err("observe mode cannot change deny rules".into());
                    }
                    let p = parse_protocol(proto)?;
                    let k = key_with_protocol(ip, port, p)?;
                    self.remove(k)?;
                    Ok(format!(
                        "removed destination={} protocol={}\n{}",
                        destination(&k),
                        protocol_name(&k),
                        self.list()?
                    ))
                }
                ["remove-udp", ip, port] => {
                    if !self.enforce {
                        return Err("observe mode cannot change deny rules".into());
                    }
                    let k = key_with_protocol(ip, port, UDP)?;
                    self.remove(k)?;
                    Ok(format!(
                        "removed destination={} protocol=udp\n{}",
                        destination(&k),
                        self.list()?
                    ))
                }
                ["replace", pairs @ ..] => {
                    if pairs.is_empty() || !pairs.len().is_multiple_of(2) {
                        return Err("expected replace IP PORT [IP PORT ...]".into());
                    }
                    let mut keys = Vec::with_capacity(pairs.len() / 2);
                    for chunk in pairs.chunks_exact(2) {
                        keys.push(key(chunk[0], chunk[1])?);
                    }
                    let ids = self.replace(&keys)?;
                    let summary = ids.iter().map(u32::to_string).collect::<Vec<_>>().join(",");
                    Ok(format!(
                        "replaced count={} ids={summary}\n{}",
                        ids.len(),
                        self.list()?
                    ))
                }
                _ => Err(
                    "expected list | add IP PORT [tcp|udp] | remove IP PORT [tcp|udp] | add-udp IP PORT | remove-udp IP PORT | replace IP PORT [IP PORT ...]"
                        .into(),
                ),
            }
        }
        pub async fn serve(&mut self, mut stream: tokio::net::UnixStream) -> Result<(), Error> {
            if stream.peer_cred()?.uid() != 0 {
                return Ok(());
            }
            // The request ends at EOF. Bound allocation and time even for local root.
            let exchange = async {
                let mut bytes = Vec::new();
                (&mut stream).take(1025).read_to_end(&mut bytes).await?;
                let result = if bytes.len() > 1024 {
                    Err("request exceeds 1024 bytes".into())
                } else {
                    std::str::from_utf8(&bytes)
                        .map_err(|e| -> Error { e.into() })
                        .and_then(|s| self.command(s))
                };
                let reply = match result {
                    Ok(s) => format!("ok {s}\n"),
                    Err(e) => {
                        let mut detail = e.to_string();
                        let mut source = e.source();
                        while let Some(cause) = source {
                            detail.push_str(&format!(": {cause}"));
                            source = cause.source();
                        }
                        format!("error {detail}\n{}\n", self.list()?)
                    }
                };
                stream.write_all(reply.as_bytes()).await?;
                Ok::<(), Error>(())
            };
            // A disconnected/malformed control client cannot tear down the monitor.
            if let Ok(Err(error)) = tokio::time::timeout(Duration::from_secs(2), exchange).await {
                eprintln!("policy control transport error: {error}");
            }
            Ok(())
        }
    }
    pub fn client(args: &[String]) -> Result<(), Error> {
        let (allow_any_host, command) = parse_client_args(args)?;
        let hostname = std::fs::read_to_string("/etc/hostname").ok();
        if !crate::scope::host_allowed(hostname.as_deref(), allow_any_host) {
            return Err(
                "policy control requires veil-warden-sandbox unless --allow-any-host is set".into(),
            );
        }
        let stream = UnixStream::connect_addr(&SocketAddr::from_abstract_name(SOCKET)?)?;
        stream.set_nonblocking(true)?;
        let runtime = tokio::runtime::Builder::new_current_thread()
            .enable_io()
            .enable_time()
            .build()?;
        let reply = runtime.block_on(async {
            let mut stream = tokio::net::UnixStream::from_std(stream)?;
            if stream.peer_cred()?.uid() != 0 {
                return Err::<String, Error>("policy server must be root".into());
            }
            tokio::time::timeout(Duration::from_secs(3), async {
                stream.write_all(command.join(" ").as_bytes()).await?;
                stream.shutdown().await?;
                let mut reply = String::new();
                stream.take(4097).read_to_string(&mut reply).await?;
                if reply.len() > 4096 {
                    return Err("control response exceeds limit".into());
                }
                Ok::<String, Error>(reply)
            })
            .await?
        })?;
        print!("{reply}");
        if !reply.starts_with("ok ") {
            return Err("policy update rejected; see current state above".into());
        }
        Ok(())
    }
}
#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn strict_tuple() {
        for (ip, port) in [
            ("bad", "443"),
            ("localhost", "443"),
            ("::1", "0"),
            ("127.0.0.1", "65536"),
        ] {
            assert!(key(ip, port).is_err());
        }
        assert_eq!(
            key("127.0.0.1", "443").unwrap(),
            key("::ffff:127.0.0.1", "443").unwrap()
        );
        assert_ne!(key("::1", "443").unwrap(), key("127.0.0.1", "443").unwrap());
        assert_eq!(destination(&key("::1", "443").unwrap()), "[::1]:443");
    }
    #[test]
    fn client_args_keep_sandbox_default_and_support_opt_in() {
        let args = |s: &str| s.split_whitespace().map(str::to_owned).collect::<Vec<_>>();
        let list_args = args("list");
        let (allow, cmd) = parse_client_args(&list_args).unwrap();
        assert!(!allow && cmd == ["list"]);
        let add_args = args("--allow-any-host add 127.0.0.1 8080");
        let (allow, cmd) = parse_client_args(&add_args).unwrap();
        assert!(allow && cmd == ["add", "127.0.0.1", "8080"]);
        let replace_args = args("--allow-any-host replace 127.0.0.1 8080 ::1 9090");
        let (allow, cmd) = parse_client_args(&replace_args).unwrap();
        assert!(allow && cmd == ["replace", "127.0.0.1", "8080", "::1", "9090"]);
        let add_udp = args("--allow-any-host add 127.0.0.1 443 udp");
        let (allow, cmd) = parse_client_args(&add_udp).unwrap();
        assert!(allow && cmd == ["add", "127.0.0.1", "443", "udp"]);
        let add_udp_short = args("--allow-any-host add-udp 127.0.0.1 53");
        let (allow, cmd) = parse_client_args(&add_udp_short).unwrap();
        assert!(allow && cmd == ["add-udp", "127.0.0.1", "53"]);
        for bad in [
            "",
            "--allow-any-host",
            "--allow-any-host add 127.0.0.1 0",
            "--allow-any-host add 127.0.0.1 443 icmp",
            "--allow-any-host add-udp 127.0.0.1 0",
            "add --allow-any-host 127.0.0.1 8080",
            "replace",
            "replace 127.0.0.1",
            "replace 127.0.0.1 0",
        ] {
            assert!(parse_client_args(&args(bad)).is_err(), "{bad}");
        }
    }
}
