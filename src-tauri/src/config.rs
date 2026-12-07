//! 固化的发现配置：10 组吉利安全端口段。
//! 避开 1024 以下特权端口与常见高危/高占用端口。
//! 发现机制：UDP 广播自动应答，不逐 IP 扫描，不绑定固定网段。

/// 10 组预设安全端口段，每组 8 个端口，全部落在 49152-65535 动态端口范围。
/// 编号取 6/8/9 吉利数字，避开 3389/445/3306/8080 等高危高占用端口。
pub const PORT_RANGES: [(u16, u16); 10] = [
    (51660, 51667),
    (51880, 51887),
    (51990, 51997),
    (52660, 52667),
    (52880, 52887),
    (52990, 52997),
    (53660, 53667),
    (53880, 53887),
    (54660, 54667),
    (54880, 54887),
];

#[allow(dead_code)]
pub const GROUP_SIZE: usize = 8;
pub const TOTAL_PORTS: usize = 80;

/// 展开全部允许端口。
#[allow(dead_code)]
pub fn all_ports() -> Vec<u16> {
    let mut out = Vec::with_capacity(TOTAL_PORTS);
    for &(lo, hi) in &PORT_RANGES {
        for p in lo..=hi {
            out.push(p);
        }
    }
    out
}

/// 展开指定组（1-10）的端口。
pub fn group_ports(group: usize) -> Option<Vec<u16>> {
    let &(lo, hi) = PORT_RANGES.get(group.checked_sub(1)?)?;
    Some((lo..=hi).collect())
}

/// 判断端口是否在允许的 10 组范围内。
#[allow(dead_code)]
pub fn is_allowed_port(port: u16) -> bool {
    PORT_RANGES.iter().any(|&(lo, hi)| port >= lo && port <= hi)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn ports_are_valid() {
        assert_eq!(all_ports().len(), 80);
        for p in all_ports() {
            assert!(p >= 49152 && p <= 65535);
            assert!(is_allowed_port(p));
        }
        assert!(!is_allowed_port(80));
        assert!(!is_allowed_port(3389));
        assert!(!is_allowed_port(50000));
    }

    #[test]
    fn group_lookup() {
        assert_eq!(group_ports(1).unwrap()[0], 51660);
        assert_eq!(group_ports(10).unwrap()[7], 54887);
        assert!(group_ports(0).is_none());
        assert!(group_ports(11).is_none());
    }
}
