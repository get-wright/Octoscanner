//! Writing a scan report to standard output or to `--output`.

use std::fs::{self, File, OpenOptions};
use std::io::{self, BufWriter, Write};
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};

static TMP_SEQ: AtomicUsize = AtomicUsize::new(0);

pub(crate) enum OutputWriteError {
    Cancelled,
    Io(io::Error),
}

impl From<io::Error> for OutputWriteError {
    fn from(err: io::Error) -> Self {
        Self::Io(err)
    }
}

/// Writes the report that `render` produces to `output`, or to standard output without it.
///
/// A regular or new file gets it piece by piece, in a temporary file beside it that takes its
/// place once the report is complete. Standard output and special files such as pipes get it
/// only when it is complete, so that nobody reads half a report there. After `cancel` is set,
/// no report is put in place.
pub(crate) fn write_report(
    output: Option<&Path>,
    cancel: &AtomicBool,
    render: impl FnOnce(&mut dyn Write) -> io::Result<()>,
) -> Result<(), OutputWriteError> {
    match output {
        Some(path) if !is_special_file(path) => replace_file(path, cancel, render),
        Some(path) => {
            let report = render_in_memory(cancel, render)?;
            write_and_flush(&mut OpenOptions::new().write(true).open(path)?, &report)
        }
        None => {
            let report = render_in_memory(cancel, render)?;
            write_and_flush(&mut io::stdout().lock(), &report)
        }
    }
}

/// Whether `path` is something that a new file must not replace, such as `/dev/null` or a pipe.
fn is_special_file(path: &Path) -> bool {
    fs::metadata(path).is_ok_and(|meta| !meta.file_type().is_file())
}

fn check_cancel(cancel: &AtomicBool) -> Result<(), OutputWriteError> {
    if cancel.load(Ordering::Relaxed) {
        return Err(OutputWriteError::Cancelled);
    }
    Ok(())
}

fn render_in_memory(
    cancel: &AtomicBool,
    render: impl FnOnce(&mut dyn Write) -> io::Result<()>,
) -> Result<Vec<u8>, OutputWriteError> {
    let mut report = Vec::new();
    render(&mut report)?;
    check_cancel(cancel)?;
    Ok(report)
}

fn write_and_flush(out: &mut dyn Write, report: &[u8]) -> Result<(), OutputWriteError> {
    out.write_all(report)?;
    out.flush()?;
    Ok(())
}

/// Puts the report in place of `path`, which stays as it is if anything fails.
fn replace_file(
    path: &Path,
    cancel: &AtomicBool,
    render: impl FnOnce(&mut dyn Write) -> io::Result<()>,
) -> Result<(), OutputWriteError> {
    let (tmp_path, tmp_file) = create_temp_beside(path)?;
    let replaced = write_buffered(tmp_file, render)
        .map_err(OutputWriteError::Io)
        .and_then(|()| check_cancel(cancel))
        .and_then(|()| Ok(fs::rename(&tmp_path, path)?));
    if replaced.is_err() {
        let _ = fs::remove_file(&tmp_path);
    }
    replaced
}

/// Creates a hidden file of a name that no other has, in the folder of `path`.
fn create_temp_beside(path: &Path) -> io::Result<(PathBuf, File)> {
    let parent = match path.parent() {
        Some(p) if !p.as_os_str().is_empty() => p,
        _ => Path::new("."),
    };
    let file_name = path
        .file_name()
        .map(|n| n.to_string_lossy().to_string())
        .unwrap_or_else(|| "report".to_string());
    let pid = std::process::id();

    loop {
        let seq = TMP_SEQ.fetch_add(1, Ordering::Relaxed);
        let candidate = parent.join(format!(".{file_name}.octoscanner-{pid}-{seq}.tmp"));
        match OpenOptions::new()
            .write(true)
            .create_new(true)
            .open(&candidate)
        {
            Ok(file) => return Ok((candidate, file)),
            Err(err) if err.kind() == io::ErrorKind::AlreadyExists => continue,
            Err(err) => return Err(err),
        }
    }
}

/// Writes the report into `file` through a small buffer, and closes the file.
fn write_buffered(
    file: File,
    render: impl FnOnce(&mut dyn Write) -> io::Result<()>,
) -> io::Result<()> {
    let mut out = BufWriter::new(file);
    render(&mut out)?;
    // Without this, a failure of the last write would go unseen.
    out.flush()
}

#[cfg(test)]
mod tests {
    use super::*;

    const OLD_REPORT: &str = "the report of the run before";

    /// A new folder that holds the report of an earlier run.
    fn folder_with_old_report(test: &str) -> PathBuf {
        let folder =
            std::env::temp_dir().join(format!("octoscanner_output_{test}_{}", std::process::id()));
        let _ = fs::remove_dir_all(&folder);
        fs::create_dir_all(&folder).unwrap();
        fs::write(folder.join("report"), OLD_REPORT).unwrap();
        folder
    }

    fn files_in(folder: &Path) -> Vec<PathBuf> {
        let entries = fs::read_dir(folder).unwrap();
        entries.map(|entry| entry.unwrap().path()).collect()
    }

    /// Far more than the buffer holds, in pieces as small as a renderer writes them.
    fn write_many_pieces(out: &mut dyn Write) -> io::Result<()> {
        (0..1000).try_for_each(|_| out.write_all(&[b'x'; 100]))
    }

    #[test]
    fn a_file_gets_the_report_in_pieces_and_is_replaced_at_the_end() {
        let folder = folder_with_old_report("pieces");
        let target = folder.join("report");

        let written = write_report(Some(&target), &AtomicBool::new(false), |out| {
            write_many_pieces(out)?;
            let beside = files_in(&folder).into_iter().find(|file| *file != target);
            assert!(fs::metadata(beside.unwrap())?.len() > 90_000);
            assert_eq!(fs::read_to_string(&target)?, OLD_REPORT);
            Ok(())
        });

        assert!(written.is_ok());
        assert_eq!(fs::read(&target).unwrap(), vec![b'x'; 100_000]);
        assert_eq!(files_in(&folder), [target]);
        fs::remove_dir_all(folder).unwrap();
    }

    #[test]
    fn a_cancel_while_writing_keeps_the_old_report() {
        let folder = folder_with_old_report("cancel");
        let target = folder.join("report");
        let cancel = AtomicBool::new(false);

        let written = write_report(Some(&target), &cancel, |out| {
            write_many_pieces(out)?;
            cancel.store(true, Ordering::Relaxed);
            write_many_pieces(out)
        });

        assert!(matches!(written, Err(OutputWriteError::Cancelled)));
        assert_eq!(fs::read_to_string(&target).unwrap(), OLD_REPORT);
        assert_eq!(files_in(&folder), [target]);
        fs::remove_dir_all(folder).unwrap();
    }
}
