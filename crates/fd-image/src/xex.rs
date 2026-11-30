use aes::Aes128;
use aes::cipher::{BlockDecrypt, KeyInit, generic_array::GenericArray};

use crate::build::{Builder, ImportRow, NO_INDEX, Name, SectionRow};
use crate::read::{self, le16, le32};
use crate::types::*;

const RETAIL_KEY: [u8; 16] =
    [0x20, 0xb1, 0x85, 0xa5, 0x9d, 0x28, 0xfd, 0xc3, 0x40, 0x58, 0x3f, 0xbb, 0x08, 0x96, 0xbf, 0x91];
const DEVKIT_KEY: [u8; 16] = [0; 16];

const KEY_FILE_FORMAT: u32 = 0x0000_03ff;
const KEY_ENTRY_POINT: u32 = 0x0001_0100;
const KEY_IMAGE_BASE: u32 = 0x0001_0201;
const KEY_IMPORT_LIBRARIES: u32 = 0x0001_03ff;
const KEY_ORIGINAL_PE_NAME: u32 = 0x0001_83ff;
const KEY_TLS_INFO: u32 = 0x0002_0104;

const COMPRESSION_NONE: u16 = 0;
const COMPRESSION_BASIC: u16 = 1;
const COMPRESSION_NORMAL: u16 = 2;

const IMAGE_FILE_MACHINE_POWERPCBE: u16 = 0x01f2;
const SECTION_SIZE: usize = 40;
const SCN_CNT_CODE: u32 = 0x20;
const SCN_MEM_DISCARDABLE: u32 = 0x0200_0000;
const SCN_MEM_EXECUTE: u32 = 0x2000_0000;
const SCN_MEM_READ: u32 = 0x4000_0000;
const SCN_MEM_WRITE: u32 = 0x8000_0000;
const DIR_EXCEPTION: usize = 3;

const EXPORTS: &str = include_str!("../data/xbox_exports.tsv");

pub(crate) struct XexInfo {
    pub base: u64,
    pub entry: u64,
    pub libraries: Vec<XexLibrary>,
    pub original_name: Option<String>,
    pub tls_slots: Option<u32>,
}

pub(crate) struct XexLibrary {
    pub name: String,
    pub records: Vec<u32>,
    pub words: Vec<u32>,
}

fn be16(d: &[u8], off: usize) -> Option<u16> {
    Some(u16::from_be_bytes(d.get(off..off.checked_add(2)?)?.try_into().ok()?))
}

fn be32(d: &[u8], off: usize) -> Option<u32> {
    Some(u32::from_be_bytes(d.get(off..off.checked_add(4)?)?.try_into().ok()?))
}

pub(crate) fn is_xex(data: &[u8]) -> bool {
    data.starts_with(b"XEX2")
}

fn malformed(what: &'static str, at: usize) -> LoadError {
    LoadError::Malformed { what, at: at as u64 }
}

pub(crate) fn decode(data: &[u8]) -> Result<(Vec<u8>, XexInfo), LoadError> {
    let pe_off = be32(data, 8).ok_or(malformed("XEX header truncated", 8))? as usize;
    let security = be32(data, 0x10).ok_or(malformed("XEX header truncated", 0x10))? as usize;
    let count = be32(data, 0x14).ok_or(malformed("XEX header truncated", 0x14))? as usize;
    let mut headers = Vec::new();
    for i in 0..count.min(4096) {
        let at = 0x18 + i * 8;
        let key = be32(data, at).ok_or(malformed("optional header table truncated", at))?;
        let value = be32(data, at + 4).ok_or(malformed("optional header table truncated", at))?;
        headers.push((key, value));
    }
    let header = |key: u32| headers.iter().find(|&&(k, _)| k == key).map(|&(_, v)| v);

    let image_size = be32(data, security + 4).ok_or(malformed("security info truncated", security))? as usize;
    let load_address = be32(data, security + 0x110).ok_or(malformed("security info truncated", security))?;
    let base = header(KEY_IMAGE_BASE).unwrap_or(load_address) as u64;
    let entry = header(KEY_ENTRY_POINT).unwrap_or(0) as u64;
    let wrapped: [u8; 16] = data
        .get(security + 0x150..security + 0x160)
        .and_then(|k| k.try_into().ok())
        .ok_or(malformed("security info truncated", security))?;

    let format_off = header(KEY_FILE_FORMAT).ok_or(malformed("file format header missing", 0x18))? as usize;
    let format_size =
        be32(data, format_off).ok_or(malformed("file format header truncated", format_off))? as usize;
    let encryption =
        be16(data, format_off + 4).ok_or(malformed("file format header truncated", format_off))?;
    let compression =
        be16(data, format_off + 6).ok_or(malformed("file format header truncated", format_off))?;
    let format = data
        .get(format_off..format_off.saturating_add(format_size))
        .ok_or(malformed("file format header truncated", format_off))?;
    let payload = data.get(pe_off..).ok_or(malformed("image data missing", pe_off))?;
    if image_size == 0 || image_size > 0x2000_0000 {
        return Err(malformed("implausible image size", security + 4));
    }

    let mut image = None;
    let keys: &[[u8; 16]] = if encryption == 0 { &[[0; 16]] } else { &[RETAIL_KEY, DEVKIT_KEY] };
    for master in keys {
        let mut plain = payload.to_vec();
        if encryption != 0 {
            let session = unwrap_key(master, &wrapped);
            cbc_decrypt(&session, &mut plain);
        }
        let decoded = match compression {
            COMPRESSION_NONE => Some(plain),
            COMPRESSION_BASIC => basic(format, &plain, image_size),
            COMPRESSION_NORMAL => normal(format, &plain, image_size),
            _ => return Err(LoadError::Unsupported { found: format!("XEX2 compression {compression}") }),
        };
        if let Some(bytes) = decoded.filter(|b| b.starts_with(b"MZ")) {
            image = Some(bytes);
            break;
        }
    }
    let mut image =
        image.ok_or(malformed("image does not decrypt or decompress with a known key", pe_off))?;
    image.resize(image_size, 0);

    let mut libraries = Vec::new();
    if let Some(off) = header(KEY_IMPORT_LIBRARIES) {
        libraries = import_libraries(data, off as usize).unwrap_or_default();
    }
    let original_name = header(KEY_ORIGINAL_PE_NAME).and_then(|off| {
        let off = off as usize;
        let len = be32(data, off)? as usize;
        let raw = data.get(off + 4..off + len.max(4))?;
        let end = raw.iter().position(|&b| b == 0).unwrap_or(raw.len());
        Some(String::from_utf8_lossy(raw.get(..end)?).into_owned())
    });
    let tls_slots = header(KEY_TLS_INFO).and_then(|off| be32(data, off as usize));
    for lib in &mut libraries {
        lib.words = lib
            .records
            .iter()
            .map(|&r| (r as u64).checked_sub(base).and_then(|o| be32(&image, o as usize)).unwrap_or(u32::MAX))
            .collect();
    }
    bind_thunks(&mut image, base, &libraries);
    Ok((image, XexInfo { base, entry, libraries, original_name, tls_slots }))
}

fn bind_thunks(image: &mut [u8], base: u64, libraries: &[XexLibrary]) {
    for lib in libraries {
        let mut slots: Vec<(u32, u32)> = Vec::new();
        for (&record, &word) in lib.records.iter().zip(&lib.words) {
            let Some(off) = (record as u64).checked_sub(base).map(|o| o as usize) else { continue };
            let ordinal = word & 0xffff;
            match word >> 24 {
                0 => slots.push((ordinal, record)),
                1 => {
                    let Some(&(_, slot)) = slots.iter().rev().find(|&&(o, _)| o == ordinal) else { continue };
                    let ha = (slot.wrapping_add(0x8000) >> 16) & 0xffff;
                    let lo = slot & 0xffff;
                    let lis = 0x3d60_0000 | ha;
                    let lwz = 0x816b_0000 | lo;
                    if let Some(dst) = image.get_mut(off..off + 8) {
                        dst[..4].copy_from_slice(&lis.to_be_bytes());
                        dst[4..].copy_from_slice(&lwz.to_be_bytes());
                    }
                }
                _ => {}
            }
        }
    }
}

fn unwrap_key(master: &[u8; 16], wrapped: &[u8; 16]) -> [u8; 16] {
    let cipher = Aes128::new(GenericArray::from_slice(master));
    let mut block = GenericArray::clone_from_slice(wrapped);
    cipher.decrypt_block(&mut block);
    block.into()
}

fn cbc_decrypt(key: &[u8; 16], data: &mut [u8]) {
    let cipher = Aes128::new(GenericArray::from_slice(key));
    let mut prev = [0u8; 16];
    for chunk in data.as_chunks_mut::<16>().0 {
        let saved = *chunk;
        let block = GenericArray::from_mut_slice(chunk);
        cipher.decrypt_block(block);
        for (b, p) in chunk.iter_mut().zip(prev) {
            *b ^= p;
        }
        prev = saved;
    }
}

fn basic(format: &[u8], plain: &[u8], image_size: usize) -> Option<Vec<u8>> {
    let mut out = Vec::with_capacity(image_size);
    let mut src = 0usize;
    let mut at = 8;
    while at + 8 <= format.len() {
        let data_size = be32(format, at)? as usize;
        let zero_size = be32(format, at + 4)? as usize;
        at += 8;
        out.extend_from_slice(plain.get(src..src.checked_add(data_size)?)?);
        src += data_size;
        out.resize(out.len().checked_add(zero_size)?.min(image_size), 0);
        if out.len() >= image_size {
            break;
        }
    }
    Some(out)
}

fn normal(format: &[u8], plain: &[u8], image_size: usize) -> Option<Vec<u8>> {
    let window = be32(format, 8)?;
    let mut block_size = be32(format, 12)? as usize;
    let window = match window {
        0x8000 => lzxd::WindowSize::KB32,
        0x1_0000 => lzxd::WindowSize::KB64,
        0x2_0000 => lzxd::WindowSize::KB128,
        0x4_0000 => lzxd::WindowSize::KB256,
        0x8_0000 => lzxd::WindowSize::KB512,
        0x10_0000 => lzxd::WindowSize::MB1,
        0x20_0000 => lzxd::WindowSize::MB2,
        _ => return None,
    };
    let mut lzx = lzxd::Lzxd::new(window);
    let mut out = Vec::with_capacity(image_size);
    let mut pos = 0usize;
    while block_size != 0 && out.len() < image_size {
        let block = plain.get(pos..pos.checked_add(block_size)?)?;
        let next = be32(block, 0)? as usize;
        let mut at = 24;
        loop {
            let chunk_size = be16(block, at)? as usize;
            at += 2;
            if chunk_size == 0 {
                break;
            }
            let chunk = block.get(at..at.checked_add(chunk_size)?)?;
            at += chunk_size;
            let want = (image_size - out.len()).min(0x8000);
            if want == 0 {
                break;
            }
            let frame = lzx.decompress_next(chunk, want).ok()?;
            out.extend_from_slice(frame);
        }
        pos += block_size;
        block_size = next;
    }
    Some(out)
}

fn import_libraries(data: &[u8], off: usize) -> Option<Vec<XexLibrary>> {
    let strings_size = be32(data, off + 4)? as usize;
    let count = be32(data, off + 8)? as usize;
    let strings = data.get(off + 12..off + 12 + strings_size)?;
    let names: Vec<String> = strings
        .split(|&b| b == 0)
        .filter(|s| !s.is_empty())
        .map(|s| String::from_utf8_lossy(s).into_owned())
        .collect();
    let mut at = off + 12 + strings_size;
    let mut out = Vec::new();
    for _ in 0..count.min(256) {
        let size = be32(data, at)? as usize;
        let name_index = be16(data, at + 36)? as usize;
        let record_count = be16(data, at + 38)? as usize;
        let mut records = Vec::with_capacity(record_count);
        for r in 0..record_count {
            records.push(be32(data, at + 40 + r * 4)?);
        }
        out.push(XexLibrary {
            name: names.get(name_index).cloned().unwrap_or_default(),
            records,
            words: Vec::new(),
        });
        if size == 0 {
            break;
        }
        at += size;
    }
    Some(out)
}

fn export_name(library: &str, ordinal: u32) -> Option<&'static str> {
    let module = library.split('.').next()?.to_ascii_lowercase();
    EXPORTS.lines().find_map(|line| {
        let mut f = line.split('\t');
        let (m, o, n) = (f.next()?, f.next()?, f.next()?);
        (m == module && o.parse::<u32>().ok()? == ordinal).then_some(n)
    })
}

pub(crate) fn load<'d>(image: &'d [u8], info: &XexInfo) -> Result<Builder<'d>, LoadError> {
    let pe_off = read::u32(image, 0x3c).ok_or(malformed("decoded image has no PE header", 0x3c))? as u64;
    if read::slice(image, pe_off, 4) != Some(b"PE\0\0") {
        return Err(malformed("decoded image has no PE header", pe_off as usize));
    }
    let coff_off = pe_off + 4;
    let coff =
        read::slice(image, coff_off, 20).ok_or(malformed("COFF header truncated", coff_off as usize))?;
    let (machine, section_count, opt_size) = (le16(coff, 0), le16(coff, 2), le16(coff, 16));
    if machine != IMAGE_FILE_MACHINE_POWERPCBE {
        return Err(LoadError::Unsupported {
            found: format!("XEX2 holding a PE for machine {machine:#06x}"),
        });
    }
    let opt_off = coff_off + 20;
    let opt =
        read::slice(image, opt_off, 96).ok_or(malformed("optional header truncated", opt_off as usize))?;
    let dir_count = le32(opt, 92);
    let mut dirs = [(0u32, 0u32); 16];
    let (entries, _) = read::records(image, opt_off + 96, (dir_count as u64).min(16), 8);
    for (dir, e) in dirs.iter_mut().zip(entries) {
        *dir = (le32(e, 0), le32(e, 4));
    }

    let mut b = Builder::new(image, Format::Xex, Arch::Ppc64, Abi::Xbox360);
    b.t.image_base = info.base;
    let base = info.base;

    let table = opt_off + opt_size as u64;
    let (headers, _) = read::records(image, table, section_count as u64, SECTION_SIZE);
    let mut raw = Vec::new();
    let mut lowest = u32::MAX;
    for (index, sh) in headers.enumerate() {
        let (virtual_size, rva, raw_size, flags) = (le32(sh, 8), le32(sh, 12), le32(sh, 16), le32(sh, 36));
        let mem_size = if virtual_size != 0 { virtual_size } else { raw_size };
        let file_size = (mem_size as u64).min((image.len() as u64).saturating_sub(rva as u64));
        let mut perm = Perm::NONE;
        for (bit, p) in [(SCN_MEM_READ, Perm::R), (SCN_MEM_WRITE, Perm::W), (SCN_MEM_EXECUTE, Perm::X)] {
            if flags & bit != 0 {
                perm = perm.union(p);
            }
        }
        if flags & SCN_CNT_CODE != 0 {
            perm = perm.union(Perm::X);
        }
        let kind = if perm.executable() {
            SectionKind::Code
        } else if flags & SCN_MEM_DISCARDABLE != 0 || !perm.readable() {
            SectionKind::Other
        } else if perm.writable() {
            SectionKind::Data
        } else {
            SectionKind::ReadOnlyData
        };
        let name = b.fixed_name(table + (index * SECTION_SIZE) as u64, 8);
        let va = base + rva as u64;
        b.t.sections.push(SectionRow {
            name,
            segment: Name::EMPTY,
            va,
            size: mem_size as u64,
            file_off: rva as u64,
            file_size,
            flags: flags as u64,
            kind,
            perm,
            addressable: true,
        });
        if mem_size != 0 {
            lowest = lowest.min(rva);
            raw.push(Mapping { va, mem_size: mem_size as u64, file_off: rva as u64, file_size, perm });
        }
    }
    if lowest != u32::MAX && lowest > 0 {
        raw.push(Mapping {
            va: base,
            mem_size: lowest as u64,
            file_off: 0,
            file_size: lowest as u64,
            perm: Perm::R,
        });
    }
    b.set_mappings(raw);

    if info.entry != 0 {
        b.entry(info.entry, EntryKind::Main);
    }

    let (pdata_rva, pdata_size) = dirs[DIR_EXCEPTION];
    if pdata_rva != 0 && pdata_size != 0 {
        load_pdata(&mut b, base + pdata_rva as u64, pdata_size as u64);
    }

    for lib in &info.libraries {
        let library = b.arena_name(&lib.name);
        b.t.libraries.push(library);
        let mut last_variable: Option<u32> = None;
        for (&record, &word) in lib.records.iter().zip(&lib.words) {
            let va = record as u64;
            if word == u32::MAX {
                b.warn(Table::Imports, "import record outside the image", va);
                continue;
            }
            let (kind, ordinal) = (word >> 24, word & 0xffff);
            let name = match export_name(&lib.name, ordinal) {
                Some(n) => b.arena_name(n),
                None => b.arena_name(&format!("{}_{ordinal}", lib.name.split('.').next().unwrap_or("ord"))),
            };
            match kind {
                0 => {
                    let mut row = ImportRow::new(library, name, va);
                    row.ordinal = ordinal;
                    b.t.imports.push(row);
                    last_variable = Some((b.t.imports.len() - 1) as u32);
                }
                1 => {
                    let import = match last_variable.filter(|&i| {
                        b.t.imports
                            .get(i as usize)
                            .is_some_and(|r| r.ordinal == ordinal && r.library == library)
                    }) {
                        Some(i) => i,
                        None => {
                            let mut row = ImportRow::new(library, name, va);
                            row.ordinal = ordinal;
                            b.t.imports.push(row);
                            (b.t.imports.len() - 1) as u32
                        }
                    };
                    b.stub(va, import);
                }
                _ => b.warn(Table::Imports, "import record of unknown type", va),
            }
        }
    }
    let _ = (NO_INDEX, &info.original_name, info.tls_slots);
    Ok(b)
}

fn load_pdata(b: &mut Builder<'_>, table_va: u64, size: u64) {
    let Some(table) = b.va_slice(table_va, size).or_else(|| b.t.map.tail(b.data, table_va)) else {
        b.warn(Table::Unwind, "exception directory is not file-backed", table_va);
        return;
    };
    let mut bad = 0u32;
    for entry in table.as_chunks::<8>().0 {
        let begin = u32::from_be_bytes([entry[0], entry[1], entry[2], entry[3]]) as u64;
        let word = u32::from_be_bytes([entry[4], entry[5], entry[6], entry[7]]);
        if begin == 0 && word == 0 {
            continue;
        }
        let len = ((word >> 8) & 0x3f_ffff) as u64 * 4;
        if len == 0 || !b.t.map.is_executable(begin) {
            bad += 1;
            continue;
        }
        b.t.hints.push(FuncHint {
            start: begin,
            end: begin + len,
            source: HintSource::Pdata,
            flags: HintFlags::NONE,
            unwind: NO_INDEX,
        });
    }
    if bad > 0 {
        b.warn(Table::Unwind, "runtime function entries outside executable memory skipped", table_va);
    }
}
