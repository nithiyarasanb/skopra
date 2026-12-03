use sentinel_collectors::cpu_mem::CpuMemCollector;
use sentinel_collectors::disk::DiskCollector;
use sentinel_collectors::dns::read_configured_dns_servers;
use sentinel_collectors::journal::JournalCollector;
use sentinel_collectors::network::NetworkCollector;
use sentinel_collectors::system::collect_host_info;

#[tokio::test]
async fn verifies_live_linux_system_disk_network_and_journal_collectors() {
    let mut cpu_mem = CpuMemCollector::new();
    let host = collect_host_info(cpu_mem.system_ref());
    assert!(!host.hostname.is_empty());
    assert!(host.total_memory_bytes > 0);

    let (metrics, procs) = cpu_mem.collect(0.0, 0.0, 0.0, 0.0, 5);
    assert!(metrics.ram_total_bytes > 0);
    assert!(!procs.is_empty());

    let mut disk = DiskCollector::new();
    let (disks, _, _) = disk.collect();
    assert!(disks.iter().any(|d| d.mount_point == "/"));

    let mut net = NetworkCollector::new();
    let (net_snap, _, _, _) = net.collect(&[]).await;
    assert!(net_snap.interfaces.iter().any(|i| i.name == "lo"));
    if let Some(tun) = net_snap.interfaces.iter().find(|i| i.name == "tun0") {
        assert_eq!(tun.oper_state, "up");
        assert!(tun.is_vpn);
    }
    if std::path::Path::new("/usr/bin/openvpn3").exists() {
        let has_ovpn3 = net_snap
            .vpn_connections
            .iter()
            .any(|v| v.provider == "OpenVPN3");
        assert!(
            has_ovpn3 || net_snap.vpn_connections.is_empty(),
            "expected OpenVPN3 provider label for active/configured OpenVPN3 sessions"
        );
    }

    let (_dns_servers, _mode) = read_configured_dns_servers();

    let retention = JournalCollector::inspect_journal_retention().await;
    assert!(!retention.disk_usage.is_empty());
}
