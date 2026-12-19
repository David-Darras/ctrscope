//! Per-game facts derived from the CIA: a readable label and the module heap start.

/// Module heap start when the static module (CRS) gives no better hint.
///
/// The loader places the first module 0x44000 bytes after the page-rounded end of the main
/// program bss; that distance is the same on Pokémon X/Y and Omega Ruby/Alpha Sapphire.
pub const MODULE_HEAP_GAP: u32 = 0x44000;

/// Readable label for a known title id (update or base game), else the id itself.
pub fn label(title_id: u64) -> String {
    let id = title_id & 0x0000_0000_FFFF_FFFF_u64;
    let n = match id {
        0x0011C400 => "Pokemon Omega Ruby",
        0x0011C500 => "Pokemon Alpha Sapphire",
        0x00055D00 => "Pokemon X",
        0x00055E00 => "Pokemon Y",
        _ => return format!("{:016X}", title_id),
    };
    n.to_string()
}

/// Rounds up to a 4 KiB page.
pub fn page_up(v: u32) -> u32 {
    (v + 0xFFF) & !0xFFF
}
