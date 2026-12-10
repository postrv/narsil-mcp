//! Filesystem boundaries shared by offline software and cryptography inventories.

use anyhow::{ensure, Result};
use std::io::Read;
use std::path::Path;

/// Walk in stable order, including CI configuration, while pruning generated trees.
pub(crate) fn walker(root: &Path) -> ignore::Walk {
    ignore::WalkBuilder::new(root)
        .hidden(false)
        .require_git(false)
        .follow_links(false)
        .add_custom_ignore_filename(".narsilignore")
        .sort_by_file_path(Path::cmp)
        .filter_entry(|entry| {
            if entry.depth() == 0 {
                return true;
            }
            if entry.path_is_symlink() {
                return false;
            }
            let name = entry.file_name().to_string_lossy();
            if entry
                .path()
                .parent()
                .is_some_and(|parent| parent.ends_with(".ssh"))
            {
                return entry.file_type().is_some_and(|ty| ty.is_file())
                    && (name == "config" || name.ends_with(".pub"));
            }
            (!name.starts_with('.')
                || matches!(&*name, ".github" | ".gitlab" | ".circleci" | ".ssh"))
                && !crate::ignore::is_denied_dir_name(&name)
                && !crate::ignore::is_denied_generated_file(&name)
        })
        .build()
}

/// Open the canonical path one directory descriptor at a time. A replaced
/// ancestor cannot redirect a later lookup through a symbolic link.
#[cfg(unix)]
fn open_regular(path: &Path) -> Result<std::fs::File> {
    use rustix::fs::{open, openat, Mode, OFlags};
    use std::path::Component;
    let flags = OFlags::RDONLY | OFlags::CLOEXEC | OFlags::NOFOLLOW | OFlags::NONBLOCK;
    let mut parts = path.components().peekable();
    ensure!(
        parts.next() == Some(Component::RootDir),
        "expected an absolute inventory path"
    );
    let mut fd = open("/", flags | OFlags::DIRECTORY, Mode::empty())?;
    while let Some(part) = parts.next() {
        let Component::Normal(name) = part else {
            anyhow::bail!("invalid inventory path")
        };
        let directory = if parts.peek().is_some() {
            OFlags::DIRECTORY
        } else {
            OFlags::empty()
        };
        fd = openat(&fd, name, flags | directory, Mode::empty())?;
    }
    Ok(fd.into())
}

#[cfg(windows)]
fn open_regular(path: &Path) -> Result<std::fs::File> {
    use std::os::windows::fs::OpenOptionsExt;
    use windows::Win32::Storage::FileSystem::{FILE_SHARE_READ, FILE_SHARE_WRITE};

    // Deny rename/deletion of the opened file until the bounded read finishes.
    let file = std::fs::File::options()
        .read(true)
        .share_mode((FILE_SHARE_READ | FILE_SHARE_WRITE).0)
        .open(path)?;
    verify_opened_path(&file, path)?;
    Ok(file)
}

#[cfg(windows)]
fn verify_opened_path(file: &std::fs::File, expected: &Path) -> Result<()> {
    use std::ffi::OsString;
    use std::os::windows::{ffi::OsStringExt, io::AsRawHandle};
    use windows::Win32::Storage::FileSystem::{GetFinalPathNameByHandleW, FILE_NAME_NORMALIZED};

    use windows::Win32::Foundation::HANDLE;

    // The expected path already has Win32 verbatim form from canonicalize.
    let mut buffer = vec![0u16; 260];
    loop {
        // SAFETY: file owns this live handle for the duration of the call.
        // The Windows binding borrows the writable buffer and supplies its length.
        let size = unsafe {
            GetFinalPathNameByHandleW(
                HANDLE(file.as_raw_handle()),
                &mut buffer,
                FILE_NAME_NORMALIZED,
            )
        } as usize;
        if size == 0 {
            return Err(std::io::Error::last_os_error().into());
        }
        if size < buffer.len() {
            ensure!(
                Path::new(&OsString::from_wide(&buffer[..size])) == expected,
                "opened file is outside the inventory or linked"
            );
            return Ok(());
        }
        // In the insufficient-buffer case the OS includes the terminating NUL.
        buffer.resize(size + 1, 0);
    }
}

#[cfg(not(any(unix, windows)))]
fn open_regular(path: &Path) -> Result<std::fs::File> {
    Ok(std::fs::File::open(path)?)
}

/// Read UTF-8 from a regular file under a canonical root, bounding even a growing file.
pub(crate) fn read_text(root: &Path, path: &Path, max_bytes: u64) -> Result<String> {
    ensure!(
        path.starts_with(root) && path.canonicalize()? == path,
        "file is outside the inventory or linked"
    );
    let file = open_regular(path)?;
    let metadata = file.metadata()?;
    ensure!(metadata.is_file(), "expected a regular file");
    ensure!(
        metadata.len() <= max_bytes,
        "file exceeds the file-size limit"
    );
    let mut contents = String::new();
    file.take(max_bytes.saturating_add(1))
        .read_to_string(&mut contents)?;
    ensure!(
        contents.len() as u64 <= max_bytes,
        "file exceeds the file-size limit"
    );
    ensure!(
        path.canonicalize()? == path,
        "file changed during inventory"
    );
    Ok(contents)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[cfg(windows)]
    #[test]
    fn opened_handle_must_match_expected_file_before_reading() -> Result<()> {
        let dir = tempfile::tempdir()?;
        let first = dir.path().join("first");
        let second = dir.path().join("second");
        std::fs::write(&first, "first")?;
        std::fs::write(&second, "second")?;
        let handle = std::fs::File::open(&first)?;
        verify_opened_path(&handle, &first.canonicalize()?)?;
        assert!(verify_opened_path(&handle, &second.canonicalize()?).is_err());
        Ok(())
    }

    #[test]
    fn walker_limits_ssh_directory_to_public_inventory_inputs() -> Result<()> {
        let dir = tempfile::tempdir()?;
        let ssh = dir.path().join(".ssh");
        std::fs::create_dir_all(ssh.join("private.d"))?;
        for name in [
            "config",
            "host.pub",
            "id_rsa",
            "id.pem",
            "known_hosts",
            "private.d/main.tf",
        ] {
            std::fs::write(ssh.join(name), "")?;
        }
        let files = walker(dir.path())
            .collect::<Result<Vec<_>, _>>()?
            .into_iter()
            .filter(|entry| entry.file_type().is_some_and(|kind| kind.is_file()))
            .map(|entry| entry.file_name().to_owned())
            .collect::<Vec<_>>();
        assert_eq!(files, ["config", "host.pub"]);
        Ok(())
    }

    #[test]
    fn bounded_reads_refuse_outside_and_oversized_files() -> Result<()> {
        let dir = tempfile::tempdir()?;
        let parent = dir.path().canonicalize()?;
        let root = parent.join("app");
        std::fs::create_dir(&root)?;
        let path = root.join("example.tf");
        std::fs::write(&path, "abc")?;
        assert_eq!(read_text(&root, &path, 3)?, "abc");
        assert!(read_text(&root, &path, 2).is_err());
        assert!(read_text(&parent.join("other"), &path, 3).is_err());
        Ok(())
    }
}
