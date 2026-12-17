use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr};

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Family {
    Any,
    Ipv4,
    Ipv6,
}

pub fn parse_family(s: &str) -> Result<Family, String> {
    match s {
        "any" => Ok(Family::Any),
        "ipv4" => Ok(Family::Ipv4),
        "ipv6" => Ok(Family::Ipv6),
        other => Err(format!("invalid family '{other}' (expected any|ipv4|ipv6)")),
    }
}

/// Parses "1.2.3.4:80", "[::1]:80", "[::1]" (port 0). Bare IPv6 without
/// brackets is rejected because the colons are ambiguous with the port.
pub fn parse_addr(s: &str) -> Result<SocketAddr, String> {
    if let Some(rest) = s.strip_prefix('[') {
        let (host, tail) = rest.split_once(']').ok_or("missing ']'")?;
        let port: u16 = if tail.is_empty() {
            0
        } else {
            tail.strip_prefix(':').ok_or("expected ':port' after ']'")?
                .parse().map_err(|_| "invalid port")?
        };
        if let Ok(v6) = host.parse::<Ipv6Addr>() {
            return Ok(SocketAddr::new(IpAddr::V6(v6), port));
        }
        if let Ok(v4) = host.parse::<Ipv4Addr>() {
            return Ok(SocketAddr::new(IpAddr::V4(v4), port));
        }
        return Err(format!("invalid address '{host}'"));
    }
    match s.parse::<SocketAddr>() {
        Ok(a) => Ok(a),
        Err(_) => Err(format!("invalid address '{s}' (use a.b.c.d:port or [v6]:port)")),
    }
}

pub fn check_family(addr: SocketAddr, family: Family) -> Result<(), String> {
    let ok = match family {
        Family::Any => true,
        Family::Ipv4 => addr.is_ipv4(),
        Family::Ipv6 => addr.is_ipv6(),
    };
    if ok {
        Ok(())
    } else {
        Err(format!("address {addr} does not match configured family {family:?}"))
    }
}

pub fn parse_addr_checked(s: &str, family: Family) -> Result<SocketAddr, String> {
    let a = parse_addr(s)?;
    check_family(a, family)?;
    Ok(a)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn ipv4() {
        let a = parse_addr("127.0.0.1:25565").unwrap();
        assert_eq!(a.port(), 25565);
        assert!(a.is_ipv4());
    }

    #[test]
    fn ipv6_bracketed() {
        let a = parse_addr("[::1]:9100").unwrap();
        assert_eq!(a.port(), 9100);
        assert!(a.is_ipv6());
        let a = parse_addr("[2001:db8::1]").unwrap();
        assert_eq!(a.port(), 0);
    }

    #[test]
    fn rejects_bare_ipv6_and_garbage() {
        assert!(parse_addr("::1").is_err());
        assert!(parse_addr("no-port-here").is_err());
        assert!(parse_addr("999.1.1.1:80").is_err());
    }

    #[test]
    fn family_enforcement() {
        assert!(parse_addr_checked("127.0.0.1:80", Family::Ipv6).is_err());
        assert!(parse_addr_checked("[::1]:80", Family::Ipv4).is_err());
        assert!(parse_addr_checked("127.0.0.1:80", Family::Ipv4).is_ok());
        assert!(parse_addr_checked("[::1]:80", Family::Any).is_ok());
        assert!(parse_family("ipx").is_err());
    }
}
