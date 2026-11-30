mod filteration;
mod types;
mod utils;
use anyhow::Context;
use clap::Parser;
use filteration::{Filter, FilterArgs};
use pcap::{Capture, Device};
use std::{fs::File, io::Write, path::PathBuf};
use utils::parse_and_display_packet;

#[derive(Parser, Debug)]
#[command(version, about, long_about = None)]
struct Cli {
    #[command(flatten)]
    filter: FilterArgs,

    /// Also append matched packets as text to this file
    #[arg(short, long)]
    output: Option<PathBuf>,
}

fn main() -> anyhow::Result<()> {
    let cli = Cli::parse();

    let filter = Filter::try_from(cli.filter)?;

    let mut output = match &cli.output {
        Some(path) => Some(
            File::options()
                .append(true)
                .create(true)
                .open(path)
                .with_context(|| format!("failed to open output file {}", path.display()))?,
        ),
        None => None,
    };

    let devices = Device::list().context("failed to list capture devices")?;
    if devices.is_empty() {
        eprintln!("No Device Available");
        return Ok(());
    }
    for (idx, device) in devices.iter().enumerate() {
        println!("Device Number {}: {:#?}", idx, device.name);
    }
    print!("Choose an Interface (0-{}):", devices.len() - 1);

    std::io::stdout().flush()?;
    let mut input = String::new();

    std::io::stdin().read_line(&mut input)?;

    let selected_idx = match input.trim().parse::<usize>() {
        Ok(id) if id < devices.len() => id,

        _ => {
            eprintln!("Device ID Out Of Bound! Selecting the default (0).");
            0
        }
    };
    let selected_device = devices[selected_idx].clone();
    println!("Selected  {:#?}", selected_device);

    let device_name = selected_device.name.clone();
    let mut cap = Capture::from_device(selected_device)
        .and_then(|cap| cap.open())
        .with_context(|| {
            format!("failed to open {device_name} for capture (are you running as root or with CAP_NET_RAW?)")
        })?;

    let mut packet_count = 0;
    loop {
        match cap.next_packet() {
            Ok(packet) => {
                packet_count += 1;
                parse_and_display_packet(
                    &filter,
                    packet_count,
                    &packet,
                    output.as_mut().map(|file| file as &mut dyn Write),
                )
                .context("failed to write to output file")?;
            }
            Err(pcap::Error::TimeoutExpired) => continue,
            Err(e) => {
                eprintln!("Error capturing packet: {}", e);
                break;
            }
        }
    }
    Ok(())
}
