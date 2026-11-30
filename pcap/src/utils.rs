use crate::{
    filteration::Filter,
    types::{EtherType, EthernetHeader, IPInfo, KnownPorts, Protocol, TransportInfo},
};
use std::{
    io::{self, Write},
    net::{IpAddr, Ipv4Addr},
};

/// Parses one captured frame, applies `filter`, and prints matching packets to stdout.
/// When `output` is set, matching packets are also appended to it as text.
///
/// Malformed packets are reported on stderr and skipped; only a failure to write to
/// `output` is returned as an error.
pub fn parse_and_display_packet(
    filter: &Filter,
    packet_num: usize,
    packet: &pcap::Packet,
    output: Option<&mut dyn Write>,
) -> io::Result<()> {
    if packet.data.len() < 14 {
        println!("Packet too short for Ethernet header");
        return Ok(());
    }

    // Parse Ethernet header (14 bytes)
    let eth_header = match parse_ehternet_header(&packet.data[0..14]) {
        Ok(header) => header,
        Err(e) => {
            eprintln!("Ethernet parsing error: {}", e);
            return Ok(());
        }
    };

    if eth_header.ether_type != EtherType::Ipv4 || packet.data.len() < 34 {
        return Ok(());
    }

    let (ip_info, transport_info) = match process_ip_packet(filter, &packet.data[14..]) {
        Ok(Some(parsed)) => parsed,
        Ok(None) => return Ok(()),
        Err(e) => {
            eprintln!("IP processing error: {}", e);
            return Ok(());
        }
    };

    let banner = format!(
        "\n=== Packet {} ===\nTotal Length: {} bytes\n",
        packet_num,
        packet.data.len()
    );
    print!("{banner}");
    display_packet(&eth_header, &ip_info, &transport_info);

    if let Some(out) = output {
        out.write_all(banner.as_bytes())?;
        write_packet(&eth_header, &ip_info, &transport_info, out)?;
    }
    Ok(())
}

/// Parses the IPv4 and transport headers. Returns `Ok(None)` when the packet is
/// rejected by `filter`.
fn process_ip_packet(
    filter: &Filter,
    data: &[u8],
) -> Result<Option<(IPInfo, TransportInfo)>, String> {
    let ip_info = parse_ip_header(data)?;

    if !filter.matches_ip_level(&ip_info) {
        return Ok(None);
    }

    let transport_info = parse_transport_header(data, &ip_info)?;

    if !filter.matches_transport_level(&transport_info) {
        return Ok(None);
    }

    Ok(Some((ip_info, transport_info)))
}

fn write_packet(
    eth_header: &EthernetHeader,
    ip_info: &IPInfo,
    transport_info: &TransportInfo,
    out: &mut dyn Write,
) -> io::Result<()> {
    let mut buff = String::with_capacity(400);
    buff.push_str("🔗 Ethernet:\n");
    buff.push_str(&format!(
        "   Destination MAC: {}\n",
        format_mac(&eth_header.dst_mac)
    ));
    buff.push_str(&format!(
        "   Source MAC:      {}\n",
        format_mac(&eth_header.src_mac)
    ));
    buff.push_str(&format!(
        "   EtherType:       ({:?})\n",
        eth_header.ether_type.clone()
    ));
    buff.push_str(&format!("🌐 IPv{} Header:\n", ip_info.version));
    buff.push_str(&format!(
        "   Header Length:   {} bytes\n",
        ip_info.header_length
    ));
    buff.push_str(&format!(
        "   Total Length:    {} bytes\n",
        &ip_info.total_length
    ));
    buff.push_str(&format!("   Protocol:        {} \n", &ip_info.protocol,));
    buff.push_str(&format!("   Source IP:       {}\n", ip_info.src_ip));
    buff.push_str(&format!("   Destination IP:  {}\n", ip_info.dst_ip));

    match transport_info {
        TransportInfo::Tcp {
            src_port,
            dst_port,
            seq_num,
            ack_num,
            header_length,
            flags,
            window_size,
            ..
        } => {
            buff.push_str("🔀 TCP Header:\n");
            buff.push_str(&format!("  TCP Header Length: {}\n", header_length));
            buff.push_str(&format!(
                "   {}:{} → {}:{}\n",
                ip_info.src_ip, src_port, ip_info.dst_ip, dst_port
            ));
            buff.push_str(&format!("   Sequence:        {}\n", seq_num));
            buff.push_str(&format!("   Acknowledgment:  {}\n", ack_num));
            buff.push_str(&format!(
                "   Flags:           {} ({})\n",
                flags,
                format_tcp_flags(*flags)
            ));
            buff.push_str(&format!("   Window Size:     {}\n", window_size));
            buff.push_str(&format!(
                "   Service:         {}\n",
                identify_service(*src_port, *dst_port)
            ));
        }
        TransportInfo::Udp {
            src_port,
            dst_port,
            length,
        } => {
            buff.push_str("📡 UDP Header:\n");

            buff.push_str(&format!(
                "   {}:{} → {}:{}\n",
                ip_info.src_ip, src_port, ip_info.src_ip, dst_port
            ));
            buff.push_str(&format!("   Length:          {} bytes\n", length));
            buff.push_str(&format!(
                "   Service:         {:?}\n",
                identify_service(*src_port, *dst_port)
            ));
        }
        TransportInfo::Icmp => buff.push_str("ICP Protocol\n"),
        TransportInfo::Other => buff.push_str("Other Protocols\n"),
    }
    out.write_all(buff.as_bytes())
}

fn display_packet(eth_header: &EthernetHeader, ip_info: &IPInfo, transport_info: &TransportInfo) {
    println!("🔗 Ethernet:");
    println!("   Destination MAC: {}", format_mac(&eth_header.dst_mac));
    println!("   Source MAC:      {}", format_mac(&eth_header.src_mac));
    println!("   EtherType:       ({:?})", eth_header.ether_type.clone());
    println!("🌐 IPv{} Header:", ip_info.version);
    println!("   Header Length:   {} bytes", ip_info.header_length);
    println!("   Total Length:    {} bytes", &ip_info.total_length);
    println!("   Protocol:        {} ", &ip_info.protocol,);
    println!("   Source IP:       {}", ip_info.src_ip);
    println!("   Destination IP:  {}", ip_info.dst_ip);

    match transport_info {
        TransportInfo::Tcp {
            src_port,
            dst_port,
            seq_num,
            ack_num,
            header_length,
            flags,
            window_size,
            ..
        } => {
            println!("🔀 TCP Header:");
            println!("  TCP Header Length: {}", header_length);
            println!(
                "   {}:{} → {}:{}",
                ip_info.src_ip, src_port, ip_info.dst_ip, dst_port
            );
            println!("   Sequence:        {}", seq_num);
            println!("   Acknowledgment:  {}", ack_num);
            println!(
                "   Flags:           {} ({})",
                flags,
                format_tcp_flags(*flags)
            );
            println!("   Window Size:     {}", window_size);
            println!(
                "   Service:         {}",
                identify_service(*src_port, *dst_port)
            );
        }
        TransportInfo::Udp {
            src_port,
            dst_port,
            length,
        } => {
            println!("📡 UDP Header:");
            println!(
                "   {}:{} → {}:{}",
                ip_info.src_ip, src_port, ip_info.src_ip, dst_port
            );
            println!("   Length:          {} bytes", length);
            println!(
                "   Service:         {:?}",
                identify_service(*src_port, *dst_port)
            );
        }
        TransportInfo::Icmp => println!("ICP Protocol"),
        TransportInfo::Other => println!("Other Protocols"),
    }
}
fn parse_transport_header(data: &[u8], ip_info: &IPInfo) -> Result<TransportInfo, String> {
    let transport_data = &data[ip_info.header_length as usize..];
    match ip_info.protocol {
        Protocol::Tcp => {
            if transport_data.len() < 20 {
                return Err("Insufficient data for TCP header".to_string());
            }
            let header_length = (transport_data[12] >> 4) * 4;
            let options = if header_length > 20 && transport_data.len() > header_length as usize {
                Some(transport_data[20..header_length as usize].to_vec())
            } else {
                None
            };

            Ok(TransportInfo::Tcp {
                src_port: u16::from_be_bytes([transport_data[0], transport_data[1]]),
                dst_port: u16::from_be_bytes([transport_data[2], transport_data[3]]),
                seq_num: u32::from_be_bytes([
                    transport_data[4],
                    transport_data[5],
                    transport_data[6],
                    transport_data[7],
                ]),
                ack_num: u32::from_be_bytes([
                    transport_data[8],
                    transport_data[9],
                    transport_data[10],
                    transport_data[11],
                ]),
                header_length,
                flags: transport_data[13],
                window_size: u16::from_be_bytes([transport_data[14], transport_data[15]]),
                checksum: u16::from_be_bytes([transport_data[16], transport_data[17]]),
                urgent_pointer: u16::from_be_bytes([transport_data[18], transport_data[19]]),
                options,
            })
        }
        Protocol::Udp => {
            if transport_data.len() < 8 {
                return Err("Insufficient data for UDP header".to_string());
            }
            Ok(TransportInfo::Udp {
                src_port: u16::from_be_bytes([transport_data[0], transport_data[1]]),
                dst_port: u16::from_be_bytes([transport_data[2], transport_data[3]]),
                length: u16::from_be_bytes([transport_data[4], transport_data[5]]),
            })
        }
        Protocol::Icmp => Ok(TransportInfo::Icmp),
        _ => Ok(TransportInfo::Other),
    }
}

fn parse_ip_header(data: &[u8]) -> Result<IPInfo, String> {
    if data.len() < 20 {
        return Err("Insufficient data for IP header".to_string());
    }

    let header_length = (data[0] & 0x0F) * 4;
    if data.len() < header_length as usize {
        return Err("Truncated IP header".to_string());
    }
    Ok(IPInfo {
        version: (data[0] >> 4) & 0x0F,
        header_length,
        total_length: u16::from_be_bytes([data[2], data[3]]),
        protocol: Protocol::from(data[9]),
        src_ip: IpAddr::V4(Ipv4Addr::new(data[12], data[13], data[14], data[15])),
        dst_ip: IpAddr::V4(Ipv4Addr::new(data[16], data[17], data[18], data[19])),
    })
}

fn format_mac(mac: &[u8; 6]) -> String {
    // mac addresses are usually and conventionally shown in lowercase {:02x}
    format!(
        "{:02x}:{:02x}:{:02x}:{:02x}:{:02x}:{:02x}",
        mac[0], mac[1], mac[2], mac[3], mac[4], mac[5]
    )
}

fn format_tcp_flags(flags: u8) -> String {
    let mut flag_names = Vec::with_capacity(6);
    if flags & 0x01 != 0 {
        flag_names.push("FIN");
    }
    if flags & 0x02 != 0 {
        flag_names.push("SYN");
    }
    if flags & 0x04 != 0 {
        flag_names.push("RST");
    }
    if flags & 0x08 != 0 {
        flag_names.push("PSH");
    }
    if flags & 0x10 != 0 {
        flag_names.push("ACK");
    }
    if flags & 0x20 != 0 {
        flag_names.push("URG");
    }

    if flag_names.is_empty() {
        "None".to_string()
    } else {
        flag_names.join(", ")
    }
}

fn identify_service(src_port: u16, dst_port: u16) -> KnownPorts {
    let port = if src_port < 1024 { src_port } else { dst_port };
    KnownPorts::from(port)
}

fn parse_ehternet_header(data: &[u8]) -> Result<EthernetHeader, String> {
    if data.len() < 14 {
        return Err("Not Enough data for Ethernet header".to_string());
    }

    Ok(EthernetHeader {
        dst_mac: [data[0], data[1], data[2], data[3], data[4], data[5]],
        src_mac: [data[6], data[7], data[8], data[9], data[10], data[11]],
        ether_type: EtherType::try_from(&data[12..14])?,
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::types::EtherType;

    /// IPv4 (no options) + TCP (no options): 10.0.0.1:443 -> 10.0.0.2:51000, SYN|ACK.
    fn ipv4_tcp_packet() -> Vec<u8> {
        let mut p = vec![
            0x45, 0x00, 0x00, 0x28, // version/IHL, DSCP, total length = 40
            0x00, 0x00, 0x00, 0x00, // id, flags/fragment
            0x40, 0x06, 0x00, 0x00, // TTL, protocol = TCP, checksum
            10, 0, 0, 1, // src
            10, 0, 0, 2, // dst
        ];
        p.extend_from_slice(&[
            0x01, 0xBB, 0xC7, 0x38, // ports 443 -> 51000
            0, 0, 0, 1, // seq
            0, 0, 0, 2, // ack
            0x50, 0x12, 0x10, 0x00, // data offset = 5, flags = SYN|ACK, window
            0, 0, 0, 0, // checksum, urgent pointer
        ]);
        p
    }

    #[test]
    fn matching_packet_is_parsed_and_written() {
        let filter = Filter::new()
            .protocol("tcp".to_string())
            .unwrap()
            .dst_port(51000);
        let (ip, transport) = process_ip_packet(&filter, &ipv4_tcp_packet())
            .unwrap()
            .expect("packet should match the filter");

        let eth = EthernetHeader {
            dst_mac: [0; 6],
            src_mac: [1; 6],
            ether_type: EtherType::Ipv4,
        };
        let mut out = Vec::new();
        write_packet(&eth, &ip, &transport, &mut out).unwrap();
        let text = String::from_utf8(out).unwrap();
        assert!(text.contains("10.0.0.1:443 → 10.0.0.2:51000"), "{text}");
        assert!(text.contains("SYN") && text.contains("ACK"), "{text}");
    }

    #[test]
    fn non_matching_packet_is_filtered_out() {
        let filter = Filter::new().src_port(22);
        assert!(
            process_ip_packet(&filter, &ipv4_tcp_packet())
                .unwrap()
                .is_none()
        );
    }

    #[test]
    fn truncated_ip_header_is_an_error() {
        assert!(process_ip_packet(&Filter::new(), &ipv4_tcp_packet()[..19]).is_err());
    }

    #[test]
    fn write_errors_are_propagated() {
        struct Failing;
        impl Write for Failing {
            fn write(&mut self, _: &[u8]) -> io::Result<usize> {
                Err(io::Error::other("disk full"))
            }
            fn flush(&mut self) -> io::Result<()> {
                Ok(())
            }
        }
        let (ip, transport) = process_ip_packet(&Filter::new(), &ipv4_tcp_packet())
            .unwrap()
            .unwrap();
        let eth = EthernetHeader {
            dst_mac: [0; 6],
            src_mac: [0; 6],
            ether_type: EtherType::Ipv4,
        };
        assert!(write_packet(&eth, &ip, &transport, &mut Failing).is_err());
    }
}
