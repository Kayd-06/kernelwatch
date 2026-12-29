//! Minimal BTF reader that finds the byte offset of a struct member.
//! Aya does not expose member offsets, and `task_struct` changes between kernels.

use anyhow::{Context, Result, bail, ensure};

const KIND_STRUCT: u32 = 4;
const KIND_UNION: u32 = 5;

struct Member {
    name: u32,
    ty: u32,
    bit_offset: u32,
}

struct Type {
    name: u32,
    kind: u32,
    size: u32,
    members: Vec<Member>,
}

pub struct Btf<'a> {
    types: Vec<Type>,
    strings: &'a [u8],
}

fn u32_at(b: &[u8], off: usize) -> Result<u32> {
    let s = b.get(off..off + 4).context("truncated BTF")?;
    Ok(u32::from_le_bytes(s.try_into().unwrap()))
}

impl<'a> Btf<'a> {
    pub fn parse(data: &'a [u8]) -> Result<Self> {
        ensure!(
            data.len() >= 24 && data[..2] == [0x9f, 0xeb],
            "not little-endian BTF data"
        );
        let hdr = u32_at(data, 4)? as usize;
        let section = |o: usize| -> Result<&'a [u8]> {
            let start = hdr + u32_at(data, o)? as usize;
            let len = u32_at(data, o + 4)? as usize;
            data.get(start..start + len)
                .context("BTF section out of range")
        };
        let (raw, strings) = (section(8)?, section(16)?);

        let mut types = vec![Type {
            name: 0,
            kind: 0,
            size: 0,
            members: Vec::new(),
        }];
        let mut off = 0;
        while off < raw.len() {
            let name = u32_at(raw, off)?;
            let info = u32_at(raw, off + 4)?;
            let size = u32_at(raw, off + 8)?;
            let (kind, vlen, kflag) = (
                (info >> 24) & 0x1f,
                (info & 0xffff) as usize,
                info >> 31 == 1,
            );
            off += 12;
            let extra = match kind {
                1 | 14 | 17 => 4,
                3 => 12,
                4 | 5 | 15 | 19 => vlen * 12,
                6 | 13 => vlen * 8,
                2 | 7..=12 | 16 | 18 => 0,
                other => bail!("unknown BTF kind {other}"),
            };
            let mut members = Vec::new();
            if kind == KIND_STRUCT || kind == KIND_UNION {
                for i in 0..vlen {
                    let m = off + i * 12;
                    let bits = u32_at(raw, m + 8)?;
                    members.push(Member {
                        name: u32_at(raw, m)?,
                        ty: u32_at(raw, m + 4)?,
                        bit_offset: if kflag { bits & 0xff_ffff } else { bits },
                    });
                }
            }
            off += extra;
            types.push(Type {
                size,
                name,
                kind,
                members,
            });
        }
        Ok(Self { types, strings })
    }

    fn name(&self, off: u32) -> &[u8] {
        let s = self.strings.get(off as usize..).unwrap_or_default();
        &s[..s.iter().position(|b| *b == 0).unwrap_or(s.len())]
    }

    fn find_struct(&self, name: &str) -> Result<&Type> {
        self.types
            .iter()
            .find(|t| t.kind == KIND_STRUCT && self.name(t.name) == name.as_bytes())
            .with_context(|| format!("struct {name} not in BTF"))
    }

    pub fn size_of(&self, struct_name: &str) -> Result<u32> {
        Ok(self.find_struct(struct_name)?.size)
    }

    /// Byte offset of `member` in `struct_name`, searching anonymous nested members.
    pub fn offset_of(&self, struct_name: &str, member: &str) -> Result<u32> {
        let ty = self.find_struct(struct_name)?;
        let bits = self
            .find(ty, member.as_bytes(), 0)
            .with_context(|| format!("{struct_name}.{member} not in BTF"))?;
        ensure!(bits % 8 == 0, "{struct_name}.{member} is a bitfield");
        Ok(bits / 8)
    }

    fn find(&self, ty: &Type, member: &[u8], depth: u8) -> Option<u32> {
        if depth > 8 {
            return None;
        }
        ty.members.iter().find_map(|m| {
            let name = self.name(m.name);
            if name == member {
                Some(m.bit_offset)
            } else if name.is_empty() {
                let inner = self.types.get(m.ty as usize)?;
                self.find(inner, member, depth + 1)
                    .map(|o| o + m.bit_offset)
            } else {
                None
            }
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn words(w: &[u32]) -> Vec<u8> {
        w.iter().flat_map(|x| x.to_le_bytes()).collect()
    }

    #[test]
    fn finds_direct_and_anonymous_members() {
        let strings = b"\0task\0tgid\0parent\0";
        let types = words(&[
            0,
            (1 << 24),
            4,
            32, // 1: int
            0,
            (KIND_UNION << 24) | 1,
            8,
            11,
            1,
            0, // 2: anon union { parent }
            1,
            (KIND_STRUCT << 24) | 2 | (1 << 31),
            32, // 3: struct task
            6,
            1,
            64, // tgid @ 8
            0,
            2,
            128, // anon @ 16
        ]);
        let mut blob = vec![0x9f, 0xeb, 1, 0];
        blob.extend(words(&[
            24,
            0,
            types.len() as u32,
            types.len() as u32,
            strings.len() as u32,
        ]));
        blob.extend(types);
        blob.extend(strings);
        let btf = Btf::parse(&blob).unwrap();
        assert_eq!(btf.size_of("task").unwrap(), 32);
        assert_eq!(btf.offset_of("task", "tgid").unwrap(), 8);
        assert_eq!(btf.offset_of("task", "parent").unwrap(), 16);
        assert!(btf.offset_of("task", "nope").is_err());
    }

    #[test]
    fn rejects_garbage() {
        assert!(Btf::parse(b"nope").is_err());
    }
}
