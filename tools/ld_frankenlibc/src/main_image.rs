//! Recover the main image's load bias using the kernel's AT_PHDR and AT_ENTRY.
//! PT_PHDR is optional. A missing header is meaningful for both fixed executables
//! and position-independent executables, which need a nonzero relocation base.
use super::{Elf64Ehdr, Elf64Phdr, PF_R, PF_X, PT_LOAD, PT_PHDR, fail};
use core::mem::{MaybeUninit, size_of};

fn header_bias(header: &Elf64Ehdr, phdrs: &[Elf64Phdr], entry: usize) -> Option<usize> {
    let table = phdrs.as_ptr() as usize;
    if header.e_ident[..7] != *b"\x7fELF\x02\x01\x01"
        || !matches!(header.e_type, 2 | 3)
        || header.e_ehsize as usize != size_of::<Elf64Ehdr>()
        || header.e_phentsize as usize != size_of::<Elf64Phdr>()
        || header.e_phnum as usize != phdrs.len()
        || header.e_phoff < size_of::<Elf64Ehdr>() as u64
    {
        return None;
    }
    let bias = entry.checked_sub(header.e_entry as usize)?;
    if header.e_type == 2 && bias != 0 {
        return None;
    }
    // Validate the inferred bias against two independent kernel addresses.
    let maps_table = phdrs.iter().any(|p| {
        p.p_type == PT_LOAD
            && p.p_flags & PF_R != 0
            && header
                .e_phoff
                .checked_sub(p.p_offset)
                .is_some_and(|offset| {
                    offset
                        .checked_add(core::mem::size_of_val(phdrs) as u64)
                        .is_some_and(|end| end <= p.p_filesz && end <= p.p_memsz)
                        && bias
                            .checked_add(p.p_vaddr as usize)
                            .and_then(|start| start.checked_add(offset as usize))
                            == Some(table)
                })
    });
    let maps_entry = phdrs.iter().any(|p| {
        p.p_type == PT_LOAD
            && p.p_flags & PF_X != 0
            && header
                .e_entry
                .checked_sub(p.p_vaddr)
                .is_some_and(|offset| offset < p.p_memsz)
    });
    (maps_table && maps_entry).then_some(bias)
}

/// The supplied table and entry come from the live kernel startup vector.
pub(super) unsafe fn load_bias(phdrs: &[Elf64Phdr], entry: usize, page_size: usize) -> usize {
    let table = phdrs.as_ptr() as usize;
    if let Some(phdr) = phdrs.iter().find(|p| p.p_type == PT_PHDR) {
        return table
            .checked_sub(phdr.p_vaddr as usize)
            .unwrap_or_else(|| fail(b"invalid main PT_PHDR address"));
    }
    // Most linkers place both headers on the same readable mapped page.
    // Read only within that page; the ELF table's file offset is not fixed.
    let page = super::align_down(table, page_size);
    if table - page >= size_of::<Elf64Ehdr>() {
        let header = unsafe { (page as *const Elf64Ehdr).read_unaligned() };
        if let Some(bias) = header_bias(&header, phdrs, entry) {
            return bias;
        }
    }

    // The ELF header can occupy a different page or be absent from PT_LOAD.
    // /proc/self/exe still names the loaded file after rename or unlink.
    let fd = unsafe { super::sys_openat(c"/proc/self/exe".as_ptr().cast()) };
    if fd >= 0 {
        let mut header = MaybeUninit::<Elf64Ehdr>::uninit();
        let complete =
            unsafe { super::sys_read_all(fd, header.as_mut_ptr().cast(), size_of::<Elf64Ehdr>()) };
        unsafe { super::sys_close(fd) };
        if complete
            && let Some(bias) = header_bias(unsafe { header.assume_init_ref() }, phdrs, entry)
        {
            return bias;
        }
    }
    fail(b"cannot locate main ELF image")
}
