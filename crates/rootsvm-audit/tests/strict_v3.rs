//! Strict sBPF v3 header checks against the runtime loader rules (SIMD-0189).

use rootsvm_audit::elf::analyze_elf;

const EHDR: usize = 64;
const PHDR: usize = 56;

#[derive(Clone, Copy)]
struct Seg {
    p_type: u32,
    p_flags: u32,
    p_offset: u64,
    p_vaddr: u64,
    p_paddr: u64,
    p_filesz: u64,
    p_memsz: u64,
}

/// Builds a v3 ELF with 16 bytes of .rodata (when `rodata` is set), 32 bytes of
/// .text, and `extra` trailing program headers laid out like the Rust linker's
/// PT_NULL header.
fn build(rodata: bool, extra: usize) -> Vec<u8> {
    let phnum = usize::from(rodata) + 1 + extra;
    let table_end = EHDR + PHDR * phnum;
    let ro_size = if rodata { 16 } else { 0 };
    let text_off = table_end + ro_size;
    let mut b = vec![0u8; text_off + 32];
    b[0..4].copy_from_slice(b"\x7fELF");
    b[4] = 2;
    b[5] = 1;
    b[6] = 1;
    b[16..18].copy_from_slice(&3u16.to_le_bytes());
    b[18..20].copy_from_slice(&247u16.to_le_bytes());
    b[20..24].copy_from_slice(&1u32.to_le_bytes());
    b[24..32].copy_from_slice(&0x1_0000_0000u64.to_le_bytes());
    b[32..40].copy_from_slice(&(EHDR as u64).to_le_bytes());
    b[48..52].copy_from_slice(&3u32.to_le_bytes());
    b[52..54].copy_from_slice(&(EHDR as u16).to_le_bytes());
    b[54..56].copy_from_slice(&(PHDR as u16).to_le_bytes());
    b[56..58].copy_from_slice(&(phnum as u16).to_le_bytes());

    let mut segs = Vec::new();
    if rodata {
        segs.push(Seg {
            p_type: 1,
            p_flags: 4,
            p_offset: table_end as u64,
            p_vaddr: 0,
            p_paddr: 0,
            p_filesz: 16,
            p_memsz: 16,
        });
    }
    segs.push(Seg {
        p_type: 1,
        p_flags: 1,
        p_offset: text_off as u64,
        p_vaddr: 0x1_0000_0000,
        p_paddr: 0x1_0000_0000,
        p_filesz: 32,
        p_memsz: 32,
    });
    for _ in 0..extra {
        segs.push(Seg {
            p_type: 0,
            p_flags: 0,
            p_offset: 0,
            p_vaddr: 0,
            p_paddr: 0,
            p_filesz: 0,
            p_memsz: 0,
        });
    }
    for (i, s) in segs.iter().enumerate() {
        put_seg(&mut b, i, s);
    }
    b
}

fn put_seg(b: &mut [u8], i: usize, s: &Seg) {
    let base = EHDR + i * PHDR;
    b[base..base + 4].copy_from_slice(&s.p_type.to_le_bytes());
    b[base + 4..base + 8].copy_from_slice(&s.p_flags.to_le_bytes());
    b[base + 8..base + 16].copy_from_slice(&s.p_offset.to_le_bytes());
    b[base + 16..base + 24].copy_from_slice(&s.p_vaddr.to_le_bytes());
    b[base + 24..base + 32].copy_from_slice(&s.p_paddr.to_le_bytes());
    b[base + 32..base + 40].copy_from_slice(&s.p_filesz.to_le_bytes());
    b[base + 40..base + 48].copy_from_slice(&s.p_memsz.to_le_bytes());
}

fn seg(b: &[u8], i: usize) -> Seg {
    let base = EHDR + i * PHDR;
    let u32_at = |o: usize| u32::from_le_bytes(b[o..o + 4].try_into().unwrap());
    let u64_at = |o: usize| u64::from_le_bytes(b[o..o + 8].try_into().unwrap());
    Seg {
        p_type: u32_at(base),
        p_flags: u32_at(base + 4),
        p_offset: u64_at(base + 8),
        p_vaddr: u64_at(base + 16),
        p_paddr: u64_at(base + 24),
        p_filesz: u64_at(base + 32),
        p_memsz: u64_at(base + 40),
    }
}

fn issues(b: &[u8]) -> Vec<String> {
    analyze_elf(b, "test.so", None, None)
        .unwrap()
        .strict_v3_issues
}

fn assert_issue(b: &[u8], needle: &str) {
    let got = issues(b);
    assert!(
        got.iter().any(|i| i.contains(needle)),
        "expected an issue containing {needle:?}, got {got:?}"
    );
}

#[test]
fn accepts_loader_layouts() {
    for elf in [
        build(true, 0),
        build(true, 1),
        build(false, 0),
        build(false, 1),
    ] {
        assert_eq!(issues(&elf), Vec::<String>::new());
    }
    // vault_v1.so is a RootSVM-compiled v3 program with .rodata and .text.
    let vault = include_bytes!("../../../site/assets/vault_v1.so");
    assert_eq!(issues(vault), Vec::<String>::new());
}

#[test]
fn ignores_headers_after_text() {
    let mut elf = build(true, 1);
    // Corrupt the trailing PT_NULL header; the loader never reads it.
    let third = EHDR + 2 * PHDR;
    elf[third..third + 8].copy_from_slice(&[0xff; 8]);
    assert_eq!(issues(&elf), Vec::<String>::new());
}

#[test]
fn rejects_bad_file_header_fields() {
    let mut elf = build(true, 1);
    elf[7] = 3; // ei_osabi
    assert_issue(&elf, "e_ident");

    let mut elf = build(true, 1);
    elf[6] = 0; // ei_version
    assert_issue(&elf, "e_ident");

    let mut elf = build(true, 1);
    elf[12] = 1; // ei_pad
    assert_issue(&elf, "e_ident");

    let mut elf = build(true, 1);
    elf[18..20].copy_from_slice(&263u16.to_le_bytes()); // EM_SBPF
    assert_issue(&elf, "EM_BPF");

    let mut elf = build(true, 1);
    elf[20..24].copy_from_slice(&0u32.to_le_bytes()); // e_version
    assert_issue(&elf, "e_version");

    let mut elf = build(true, 1);
    elf[52..54].copy_from_slice(&0u16.to_le_bytes()); // e_ehsize
    assert_issue(&elf, "program header table");

    let mut elf = build(true, 1);
    elf[32..40].copy_from_slice(&72u64.to_le_bytes()); // e_phoff
    assert_issue(&elf, "program header table");
}

#[test]
fn rejects_bad_program_headers() {
    let text = 1; // index of .text when .rodata is present

    let mut elf = build(true, 1);
    let mut s = seg(&elf, text);
    s.p_type = 0;
    put_seg(&mut elf, text, &s);
    assert_issue(&elf, "PT_LOAD");

    let mut elf = build(true, 1);
    let mut s = seg(&elf, text);
    s.p_flags = 5; // PF_R | PF_X
    put_seg(&mut elf, text, &s);
    assert_issue(&elf, "p_flags");

    let mut elf = build(true, 1);
    let mut s = seg(&elf, 0);
    s.p_paddr = 8;
    put_seg(&mut elf, 0, &s);
    assert_issue(&elf, "p_paddr");

    let mut elf = build(true, 1);
    let mut s = seg(&elf, text);
    s.p_vaddr = 0x2_0000_0000;
    s.p_paddr = 0x2_0000_0000;
    put_seg(&mut elf, text, &s);
    assert_issue(&elf, "p_vaddr");

    let mut elf = build(true, 1);
    let mut s = seg(&elf, 0);
    s.p_offset += 8;
    put_seg(&mut elf, 0, &s);
    assert_issue(&elf, "contiguous");

    let mut elf = build(true, 1);
    let mut s = seg(&elf, text);
    s.p_memsz = 24;
    put_seg(&mut elf, text, &s);
    assert_issue(&elf, "differs from p_memsz");

    let mut elf = build(true, 1);
    let mut s = seg(&elf, text);
    s.p_filesz = 1 << 32;
    s.p_memsz = 1 << 32;
    put_seg(&mut elf, text, &s);
    assert_issue(&elf, "32 bits");

    let mut elf = build(true, 1);
    let mut s = seg(&elf, text);
    s.p_filesz = 1 << 20;
    s.p_memsz = 1 << 20;
    put_seg(&mut elf, text, &s);
    assert_issue(&elf, "past the end of the file");

    let mut elf = build(true, 1);
    let mut s = seg(&elf, text);
    s.p_filesz = 30;
    s.p_memsz = 30;
    put_seg(&mut elf, text, &s);
    assert_issue(&elf, "p_filesz 30 is not 8-byte aligned");

    // PF_R first header with no second header.
    let mut elf = build(false, 0);
    let mut s = seg(&elf, 0);
    s.p_flags = 4;
    put_seg(&mut elf, 0, &s);
    assert_issue(&elf, "no second program header");
}

#[test]
fn rejects_bad_entry_point() {
    let mut elf = build(true, 1);
    elf[24..32].copy_from_slice(&0x1_0000_0004u64.to_le_bytes());
    assert_issue(&elf, "e_entry");

    // One past the last instruction of the 32-byte .text segment.
    let mut elf = build(true, 1);
    elf[24..32].copy_from_slice(&(0x1_0000_0000u64 + 32).to_le_bytes());
    assert_issue(&elf, "e_entry");

    let mut elf = build(true, 1);
    elf[24..32].copy_from_slice(&0u64.to_le_bytes());
    assert_issue(&elf, "e_entry");

    // The last instruction of .text is a valid entry.
    let mut elf = build(true, 1);
    elf[24..32].copy_from_slice(&(0x1_0000_0000u64 + 24).to_le_bytes());
    assert_eq!(issues(&elf), Vec::<String>::new());
}

#[test]
fn skips_entry_check_when_program_headers_fail() {
    let mut elf = build(true, 1);
    let mut s = seg(&elf, 1);
    s.p_type = 0;
    put_seg(&mut elf, 1, &s);
    elf[24..32].copy_from_slice(&4u64.to_le_bytes());
    let got = issues(&elf);
    assert!(got.iter().any(|i| i.contains("PT_LOAD")), "{got:?}");
    assert!(!got.iter().any(|i| i.contains("e_entry")), "{got:?}");
}

#[test]
fn legacy_versions_are_not_checked() {
    for flags in [0u32, 1, 2] {
        let mut elf = build(true, 1);
        elf[48..52].copy_from_slice(&flags.to_le_bytes());
        elf[18..20].copy_from_slice(&263u16.to_le_bytes());
        assert_eq!(issues(&elf), Vec::<String>::new());
    }
}
