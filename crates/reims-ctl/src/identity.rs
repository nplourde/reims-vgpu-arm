//! What an arm64 VM tells its guest that it is: its serial number, model, SoC name and ECID.
//!
//! All of it is QEMU's `vmapple-cfg` device, one 64 KiB block at 0x400000 that the guest's
//! firmware, Ambrosia ([`crate::ambrosia`]), reads and carries into the guest's device tree, so
//! what the guest's About This Mac, its `system_profiler` and its `ioreg -p IODeviceTree` report
//! are the strings written there. reims-ctl draws a serial number for every arm64 VM it makes and
//! keeps it in the VM's settings, and passes through what the create gave for the model and the
//! SoC name. It gives QEMU nothing for the identity of a VM made before, whose settings name no
//! values: those VMs keep QEMU's own defaults and their guests show what they showed before, since
//! an identity is what Apple's services know a Mac by and changing one makes the guest a different
//! Mac. (An x86-64 VM presents a Mac of its own another way, through its OpenCore image:
//! [`crate::opencore`].)
//!
//! What QEMU's `vmapple-cfg` holds, and what it does with it (**read** at this tree's pin of the
//! fork, `vendor/qemu`'s `hw/vmapple/cfg.c` and `hw/vmapple/vmapple.c`):
//!
//! - `ecid`, at +0x18: the machine copies `-machine uuid=` into it, so `-global vmapple-cfg.ecid=`
//!   reaches nothing. reims-ctl draws one per VM, keeps it in its settings and gives it back at
//!   every start, as the guest's macOS restore and every ticket of it are bound to it
//!   ([`Vmapple::ecid`]).
//! - `serial` at +0x500, `model` at +0x540 and `soc_name` at +0x584: each a NUL-terminated string
//!   inside a 32-byte field, and each a property of the device, so `-global vmapple-cfg.serial=…`
//!   sets it. QEMU's defaults, applied at realize, are `1234`, `VM0001` and `Apple M1 (Virtual)`.
//!   A value longer than 31 bytes is QEMU's own error ("Provided value too long for property
//!   'serial'"); [`check_text`] says the same first, in words that name the VM. QEMU also refuses
//!   a comma or a control character in these values, which its `-global` parsing takes as a
//!   separator between its arguments — the same rule [`crate::vm`] records for `net`'s MAC
//!   options (`vl.c:749`). So Apple's own model identifiers, `Mac15,3` and `VirtualMac2,1` among
//!   them, reach no guest this way, and what a VM can be given is comma-free. (mBoot's script
//!   writes its `vmmac2,2` into the block itself rather than through QEMU's options, which is why
//!   a comma works there.)
//! - `region` at +0x520: QEMU writes `D/A` there itself and gives the field no property, so it is
//!   nobody's to set.
//! - `rnd` at +0x38: drawn afresh for every QEMU process, which Ambrosia mixes into its boot seed.
//!   It is not part of what a VM is, so reims-ctl keeps none.
//! - the four MAC addresses at +0x40 to +0x58, properties `mac-en0`, `mac-en1`, `mac-wifi0` and
//!   `mac-bt0`: the machine sets none of them, and it gives no MAC to the guest from them, so the
//!   Ethernet address the guest sees is the virtio-net card's own, which reims-ctl gives each VM
//!   (`vm::random_mac`).
//!
//! What Ambrosia 0.1.3 makes of the block (**read** from its `crates/firmware/src/main.rs` and
//! `crates/ambrosia/src/tree.rs`): it reads the ECID, the seed and those four strings, puts the
//! serial, the model and the region into the guest's system configuration, `/chosen/syscfg-v2-data`
//! as `SrNm`, `Mod#` and `Regn` — an `SCfg` header, one `CNTB` record per key, then each value in a
//! slot of 32 bytes, which is where 31 bytes stops being only what QEMU accepts and becomes all the
//! guest can be told: Ambrosia cuts whatever is longer. It fills every device-tree property its
//! template flags as `syscfg/SrNm` and the like from that, and gives `/product` the SoC name as
//! `product-soc-name`.

use crate::vm::Vmapple;
use anyhow::{Result, bail};

/// The bytes a `vmapple-cfg` string field holds, its last byte for the NUL
/// (cfg.c's `char serial[32]`, and `set_fixlen_property_or_error` over the array).
pub const FIELD_MAX: usize = 31;

/// The serial numbers Apple's factories have written, as far as anyone here has counted them:
/// three factory characters, a year digit and two week digits, then five alphanumerics. **Read**
/// from published serial numbers, and never checked against the ranges the factories actually
/// hand out, which nobody has: what it is for is that an arm64 VM reports a serial of the shape
/// its guest expects, and not the `1234` QEMU gives every VM that asks for nothing.
const SERIAL_LEN: usize = 11;

/// The first character, one of the factory letters seen on Macs.
const FACTORY: [char; 10] = ['F', 'C', 'D', 'G', 'H', 'Q', 'R', 'T', 'V', 'W'];

/// The alphabet of the other characters of a serial number.
const ALNUM: [char; 36] = [
    '0', '1', '2', '3', '4', '5', '6', '7', '8', '9', 'A', 'B', 'C', 'D', 'E', 'F', 'G', 'H', 'I',
    'J', 'K', 'L', 'M', 'N', 'O', 'P', 'Q', 'R', 'S', 'T', 'U', 'V', 'W', 'X', 'Y', 'Z',
];

/// The bytes one drawn serial needs: a byte per character, but the week takes two of the shape's
/// digits out of one byte, so the last character's byte is the one before it.
const SERIAL_BYTES: usize = SERIAL_LEN - 1;

/// A serial number of that shape, drawn from the OS's random source, as a VM's MAC is
/// ([`crate::vm::random_mac`]). Nothing here is any real Mac's serial number, and a serial number
/// is not secret: what matters is that two VMs of one host do not report the same one, and that they
/// are not all QEMU's `1234`.
pub fn new_serial() -> String {
    let mut b = [0u8; SERIAL_BYTES];
    getrandom::fill(&mut b).expect("the OS's random source");
    let pick = |i: usize, m: usize| b[i] as usize % m;
    let mut s = String::with_capacity(SERIAL_LEN);
    s.push(FACTORY[pick(0, FACTORY.len())]);
    s.push(ALNUM[pick(1, ALNUM.len())]);
    s.push(ALNUM[pick(2, ALNUM.len())]);
    // The year digit, then the week of the year. Against 256 the modulo biases these slightly
    // towards the low values; for a serial number that is not worth a rejection loop.
    s.push((b'0' + pick(3, 10) as u8) as char);
    s.push_str(&format!("{:02}", 1 + pick(4, 53)));
    for i in 5..SERIAL_BYTES {
        s.push(ALNUM[pick(i, ALNUM.len())]);
    }
    s
}

/// Whether a string reaches QEMU's `vmapple-cfg` field for it intact: at most
/// [`FIELD_MAX`] bytes, no comma and no control character, which QEMU's `-global` takes as its own
/// option syntax, and not empty, which would report nothing where the guest reads a serial number
/// or a name.
pub fn check_text(what: &str, value: &str) -> Result<()> {
    if value.is_empty() {
        bail!("its {what} is empty: name a value, or name none and take QEMU's default");
    }
    if value.len() > FIELD_MAX {
        bail!(
            "its {what} is {} bytes, and QEMU's vmapple-cfg field for it holds {FIELD_MAX}: \
             {value:?}",
            value.len()
        );
    }
    if value.contains(',') || value.chars().any(char::is_control) {
        bail!(
            "its {what} has a comma or a control character, which QEMU takes as part of its \
             -global syntax: {value:?}"
        );
    }
    Ok(())
}

/// QEMU's `-global` arguments for the identity its settings name, in the order the settings name
/// them: nothing at all for a VM that names none, which is every arm64 VM made before reims-ctl
/// gave one a serial, and so keeps QEMU's `1234`, `VM0001` and `Apple M1 (Virtual)`.
pub fn qemu_globals(a: &Vmapple) -> Result<Vec<String>> {
    let mut args = Vec::new();
    for (name, value) in [
        ("serial", &a.serial),
        ("model", &a.model),
        ("soc_name", &a.soc_name),
    ] {
        if let Some(value) = value.as_deref() {
            check_text(name, value)?;
            args.extend(["-global".to_string(), format!("vmapple-cfg.{name}={value}")]);
        }
    }
    Ok(args)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn vmapple(serial: Option<&str>, model: Option<&str>, soc: Option<&str>) -> Vmapple {
        Vmapple {
            aux: "aux.img".into(),
            ecid: 0xc208_f7ea_febd_c581,
            serial: serial.map(str::to_string),
            model: model.map(str::to_string),
            soc_name: soc.map(str::to_string),
        }
    }

    /// The serial the VM reports is of Apple's shape, and no two of them are one.
    #[test]
    fn a_drawn_serial_is_of_apples_shape() {
        let mut seen = Vec::new();
        for _ in 0..200 {
            let s = new_serial();
            assert_eq!(s.len(), SERIAL_LEN, "{s}");
            assert!(
                s.chars()
                    .all(|c| c.is_ascii_digit() || c.is_ascii_uppercase()),
                "{s}"
            );
            assert!(FACTORY.contains(&s.chars().next().unwrap()), "{s}");
            assert!(s[3..6].bytes().all(|c| c.is_ascii_digit()), "{s}");
            let week: u32 = s[4..6].parse().unwrap();
            assert!((1..=53).contains(&week), "{s}");
            assert!(!seen.contains(&s), "{s} twice in 200 draws");
            seen.push(s);
        }
    }

    /// What the settings name goes to the device QEMU's `-global` names; what they leave alone
    /// reaches no argument, so QEMU keeps its default for it.
    #[test]
    fn the_globals_name_the_vmapple_cfg_device() {
        assert_eq!(
            qemu_globals(&vmapple(None, None, None)).unwrap(),
            Vec::<String>::new()
        );
        assert_eq!(
            qemu_globals(&vmapple(
                Some("Q9K317KT2AB"),
                None,
                Some("Apple M3 (Virtual)")
            ))
            .unwrap(),
            [
                "-global",
                "vmapple-cfg.serial=Q9K317KT2AB",
                "-global",
                "vmapple-cfg.soc_name=Apple M3 (Virtual)"
            ]
        );
    }

    /// A value QEMU would refuse, reims-ctl refuses first and names the VM's own value.
    #[test]
    fn a_value_that_would_not_reach_the_field_is_refused() {
        for (what, value) in [
            ("serial", ""),
            ("serial", "12345678901234567890123456789012"),
            ("model", "Mac,"),
        ] {
            let e = check_text(what, value).unwrap_err().to_string();
            assert!(e.contains(what), "{e}");
        }
        let e = check_text("soc_name", "M1\n").unwrap_err().to_string();
        assert!(e.contains("soc_name"), "{e}");
        assert!(e.contains("control character"), "{e}");
        assert!(check_text("serial", "X-1;2/3?4'5").is_ok());
    }

    /// The ECID is not a string field and gets no `-global` of its own: QEMU's machine takes it
    /// from `-machine uuid=`, which `qemu.rs` gives from the settings.
    #[test]
    fn the_ecid_gets_no_global_of_its_own() {
        let a = vmapple(Some("1234"), None, None);
        assert_eq!(a.serial.as_deref(), Some("1234"));
        let globals = qemu_globals(&a).unwrap();
        assert_eq!(globals, ["-global", "vmapple-cfg.serial=1234"]);
        assert!(globals.iter().all(|s| !s.contains("ecid")), "{globals:?}");
    }
}
