//! Read a frozen lab's small Tier mutation record using the native disk codec.
#![forbid(unsafe_code)]

use rustfs_ecstore::api::erasure::{BitrotReader, Erasure};
use rustfs_ecstore::api::set_disk::file_info_quorum_hash;
use rustfs_filemeta::{FileInfo, FileMeta};
use rustfs_utils::HashAlgorithm;
use std::collections::HashMap;
use std::env;
use std::fs;
use std::io::{self, Cursor, Error, Read, Write};
use std::path::{Path, PathBuf};

const METADATA_BUCKET: &str = ".rustfs.sys";
const SET_DRIVES: usize = 16;
const WRITE_QUORUM: usize = SET_DRIVES / 2 + 1;
const MAX_RECORD_SIZE: usize = 64 * 1024;
const MAX_META_SIZE: usize = 1024 * 1024;

#[tokio::main(flavor = "current_thread")]
async fn main() -> io::Result<()> {
    let mut args = env::args().skip(1);
    let key = args
        .next()
        .ok_or_else(|| Error::other("usage: tier-intent-payload OBJECT_KEY DRIVE_ROOT ..."))?;
    validate_key(&key)?;
    let roots = args.map(PathBuf::from).collect::<Vec<_>>();
    if roots.len() != SET_DRIVES {
        return Err(Error::other(
            "Tier intent reader requires one complete 16-drive fixture set",
        ));
    }

    let mut groups = HashMap::<[u8; 32], ShardGroup>::new();
    for root in roots {
        let object = root.join(METADATA_BUCKET).join(&key);
        let (info, shard) = match read_shard(&object, &key).await {
            Ok(value) => value,
            Err(error) if error.kind() == io::ErrorKind::NotFound => continue,
            Err(error) => return Err(error),
        };
        let group = groups
            .entry(file_info_quorum_hash(&info))
            .or_insert_with(|| ShardGroup {
                layout: info.clone(),
                shards: vec![None; SET_DRIVES],
            });
        let slot = &mut group.shards[info.erasure.index - 1];
        if slot.is_some() {
            return Err(Error::other(
                "duplicate shard index in a Tier mutation record generation",
            ));
        }
        *slot = Some(shard);
    }

    let mut quorum = groups
        .into_values()
        .filter(|group| group.shards.iter().flatten().count() >= WRITE_QUORUM);
    let group = quorum
        .next()
        .ok_or_else(|| Error::other("no Tier mutation record generation has a write quorum"))?;
    if quorum.next().is_some() {
        return Err(Error::other("ambiguous Tier mutation record generations"));
    }
    io::stdout().lock().write_all(&group.reconstruct()?)
}

fn validate_key(key: &str) -> io::Result<()> {
    let parts = key.split('/').collect::<Vec<_>>();
    let [
        "tier",
        "mutation-intents",
        "coordinators" | "records",
        a,
        b,
        file,
    ] = parts.as_slice()
    else {
        return Err(Error::other(
            "only Tier coordinator and peer intent objects may be decoded",
        ));
    };
    let id = file.strip_suffix(".json").unwrap_or_default();
    if id.len() != 32
        || !id
            .bytes()
            .all(|byte| byte.is_ascii_digit() || (b'a'..=b'f').contains(&byte))
        || *a != &id[..2]
        || *b != &id[2..4]
    {
        return Err(Error::other(
            "noncanonical Tier intent identifier or sharding prefix",
        ));
    }
    Ok(())
}

struct ShardGroup {
    layout: FileInfo,
    shards: Vec<Option<Vec<u8>>>,
}

impl ShardGroup {
    fn reconstruct(mut self) -> io::Result<Vec<u8>> {
        let size = record_size(&self.layout)?;
        let erasure = erasure(&self.layout)?;
        erasure.decode_data(&mut self.shards)?;
        let mut result = Vec::new();
        for shard in &self.shards[..erasure.data_shards] {
            result.extend_from_slice(
                shard
                    .as_ref()
                    .ok_or_else(|| Error::other("reconstructed data shard is absent"))?,
            );
        }
        if result.len() < size {
            return Err(Error::other(
                "reconstructed Tier intent is shorter than its metadata size",
            ));
        }
        result.truncate(size);
        Ok(result)
    }
}

fn bounded_read(path: &Path, limit: usize) -> io::Result<Vec<u8>> {
    let info = fs::symlink_metadata(path)?;
    if !info.is_file() || info.len() == 0 || info.len() > limit as u64 {
        return Err(Error::other(format!(
            "expected a bounded regular fixture file: {}",
            path.display()
        )));
    }
    let mut bytes = Vec::new();
    fs::File::open(path)?
        .take(limit as u64 + 1)
        .read_to_end(&mut bytes)?;
    if bytes.len() as u64 != info.len() {
        return Err(Error::other("fixture file size changed during read"));
    }
    Ok(bytes)
}

fn erasure(info: &FileInfo) -> io::Result<Erasure> {
    let data = info.erasure.data_blocks;
    let parity = info.erasure.parity_blocks;
    if data.checked_add(parity) != Some(SET_DRIVES)
        || data == 0
        || !(1..=SET_DRIVES).contains(&info.erasure.index)
    {
        return Err(Error::other(
            "Tier record erasure layout does not match the fixture set",
        ));
    }
    Erasure::try_new_with_options(
        data,
        parity,
        info.erasure.block_size,
        info.uses_legacy_checksum,
    )
    .map_err(|error| Error::other(format!("invalid Tier record erasure layout: {error}")))
}

fn record_size(info: &FileInfo) -> io::Result<usize> {
    usize::try_from(info.size)
        .ok()
        .filter(|size| (1..=MAX_RECORD_SIZE).contains(size) && *size <= info.erasure.block_size)
        .ok_or_else(|| Error::other("Tier record exceeds the bounded single-stripe reader"))
}

async fn read_shard(object: &Path, key: &str) -> io::Result<(FileInfo, Vec<u8>)> {
    let bytes = bounded_read(&object.join("xl.meta"), MAX_META_SIZE)?;
    let info = FileMeta::load(&bytes)
        .and_then(|meta| meta.into_fileinfo(METADATA_BUCKET, key, "", true, false, true))
        .map_err(|error| Error::other(format!("decode Tier record metadata: {error}")))?;
    info.validate_for_metadata_read()
        .map_err(|error| Error::other(format!("invalid Tier record metadata: {error}")))?;
    let size = record_size(&info)?;
    let erasure = erasure(&info)?;
    let shard_size = erasure.shard_file_offset(0, size, size);
    let shard = if let Some(inline) = &info.data {
        inline.to_vec()
    } else {
        if info.parts.len() != 1 || info.parts[0].number != 1 {
            return Err(Error::other("expected one part for a Tier mutation record"));
        }
        let dir = info
            .data_dir
            .map_or_else(|| object.to_path_buf(), |id| object.join(id.to_string()));
        bounded_read(&dir.join("part.1"), MAX_META_SIZE)?
    };
    let checksum = info.erasure.get_checksum_info(1);
    let algorithm =
        if info.uses_legacy_checksum && checksum.algorithm == HashAlgorithm::HighwayHash256S {
            HashAlgorithm::HighwayHash256SLegacy
        } else {
            checksum.algorithm
        };
    if !matches!(
        algorithm,
        HashAlgorithm::HighwayHash256S | HashAlgorithm::HighwayHash256SLegacy
    ) {
        if shard.len() != shard_size
            || algorithm.hash_encode(&shard).as_ref() != checksum.hash.as_ref()
        {
            return Err(Error::other(
                "Tier record whole-shard checksum does not match",
            ));
        }
        return Ok((info, shard));
    }
    let length = shard
        .len()
        .checked_sub(algorithm.size())
        .ok_or_else(|| Error::other("Tier record bitrot frame is short"))?;
    if length == 0 || length.abs_diff(shard_size) > 1 {
        return Err(Error::other(
            "Tier record bitrot frame length does not match the erasure metadata",
        ));
    }
    let mut reader = BitrotReader::new(Cursor::new(shard), length, algorithm, false);
    let mut body = vec![0; length];
    if reader.read(&mut body).await? != length {
        return Err(Error::other("incomplete verified Tier record shard"));
    }
    Ok((info, body))
}
