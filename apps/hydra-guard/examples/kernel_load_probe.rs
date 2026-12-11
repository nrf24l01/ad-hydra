//! Temporary probe: load the embedded kernel object and report the raw
//! load error exactly as aya surfaces it. Not shipped.
#![allow(dead_code)]
use aya::programs::{SchedClassifier, TcAttach, TcAttachType, links::LinkOrder};

fn main() -> anyhow::Result<()> {
    let iface = std::env::args()
        .nth(1)
        .unwrap_or_else(|| "ens18".to_string());
    let object_path = std::env::args()
        .nth(2)
        .unwrap_or_else(|| "/tmp/guard-ebpf.o".to_string());
    println!("loading {object_path} and attaching TCX on {iface}");
    let mut object = aya::Ebpf::load(std::fs::read(&object_path)?.as_slice())?;
    let names: Vec<String> = object
        .programs_mut()
        .map(|(name, _)| name.to_owned())
        .collect();
    println!("programs: {names:?}");
    for name in names {
        let program = object.program_mut(&name).unwrap();
        let classifier: &mut SchedClassifier = match (&mut *program).try_into() {
            Ok(c) => c,
            Err(error) => {
                println!("{name}: not sched_cls: {error}");
                continue;
            }
        };
        let ifindex: u32 = std::fs::read_to_string(format!("/sys/class/net/{iface}/ifindex"))?
            .trim()
            .parse()
            .map_err(|e| anyhow::anyhow!("ifindex for {iface}: {e}"))?;
        let outcome = classifier.load().and_then(|_| {
            classifier.attach(
                ifindex,
                TcAttach::Tcx {
                    attach_type: TcAttachType::Ingress,
                    order: LinkOrder::first(),
                },
            )
        });
        match outcome {
            Ok(_) => println!("{name}: load+attach OK on {iface}"),
            Err(error) => println!("{name}: FAILED: {error:#}"),
        }
    }
    Ok(())
}
