//! CSV tokenizing, decoding and format detection (rotation-agent.md §1.2–§1.4).

use core::fmt;

use csv_core::{ReadFieldResult, Reader, ReaderBuilder, Terminator};
use zeroize::{Zeroize, Zeroizing};

use super::{
    CellRef, Column, ImportError, ImportFormat, MAX_FILE_BYTES, MAX_REPORTED_CELLS, MAX_ROWS,
    TextEncoding, cp1250,
};
use crate::secret::{SecretBytes, SecretString};

const BOM: &[u8] = b"\xEF\xBB\xBF";

/// One data row, every cell in a zeroizing type. Columns a format lacks are empty.
pub(super) struct Row {
    /// Row number, header = 1.
    pub row: u32,
    /// Edge `name` / Apple `Title`.
    pub title: Zeroizing<String>,
    /// `url` / `URL`.
    pub url: Zeroizing<String>,
    /// `username` / `Username`.
    pub username: Zeroizing<String>,
    /// `password` / `Password` (may be empty).
    pub password: SecretString,
    /// Edge `note` / Apple `Notes` (may be empty).
    pub notes: SecretString,
    /// Apple `OTPAuth` (may be empty; always empty for Edge).
    pub otp_uri: SecretString,
}

/// A parsed export: its format, its rows and the unknown columns it had (§1.4: reported and ignored).
/// Every cell is wiped on drop. `Debug` prints only the format and the counts.
pub struct ParsedCsv {
    pub(super) format: ImportFormat,
    pub(super) rows: Vec<Row>,
    pub(super) extra_columns: Vec<String>,
}

impl ParsedCsv {
    /// The detected format.
    pub fn format(&self) -> ImportFormat {
        self.format
    }

    /// Number of data rows (header not counted, blank lines skipped).
    pub fn row_count(&self) -> usize {
        self.rows.len()
    }

    /// Header names of columns the format doesn't define, in file order. They are ignored, never
    /// imported (not even as notes); the preview lists them.
    pub fn extra_columns(&self) -> &[String] {
        &self.extra_columns
    }
}

impl fmt::Debug for ParsedCsv {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("ParsedCsv")
            .field("format", &self.format)
            .field("rows", &self.rows.len())
            .field("extra_columns", &self.extra_columns.len())
            .finish()
    }
}

// ---------------------------------------------------------------------------------------------------

/// Where each known column sits, and its name for errors.
struct Layout {
    format: ImportFormat,
    width: usize,
    title: (usize, &'static str),
    url: (usize, &'static str),
    username: (usize, &'static str),
    password: (usize, &'static str),
    notes: Option<(usize, &'static str)>,
    otp: Option<(usize, &'static str)>,
    names: Vec<Option<&'static str>>,
}

impl Layout {
    fn column(&self, index: usize) -> Column {
        match self.names.get(index).copied().flatten() {
            Some(n) => Column::Named(n),
            None => Column::Index(index),
        }
    }
}

/// Edge (Chromium) columns: required, then optional (rotation-agent.md §1.2).
const EDGE_REQUIRED: [&str; 4] = ["name", "url", "username", "password"];
const EDGE_OPTIONAL: &str = "note";
/// Apple Passwords columns, all required, in the spec's spelling (rotation-agent.md §1.3, §1.4).
const APPLE: [&str; 6] = ["Title", "URL", "Username", "Password", "Notes", "OTPAuth"];

/// Detects the format from the header (§1.4): names compared case-insensitively, after trimming
/// spaces, by name not position. Edge = `{name,url,username,password}` plus optional `note`;
/// Apple = all six of `{Title,URL,Username,Password,Notes,OTPAuth}`. A header holding columns that only
/// the other format has (e.g. `name` and `Title`) is ambiguous and refused. Other columns are extras.
fn detect(header: &[Zeroizing<String>]) -> Result<(Layout, Vec<String>), ImportError> {
    let norm: Vec<String> = header
        .iter()
        .map(|h| h.trim().to_ascii_lowercase())
        .collect();
    let has = |n: &str| norm.iter().any(|h| h == &n.to_ascii_lowercase());
    let edge_only = ["name", "note"];
    let apple_only = ["title", "notes", "otpauth"];
    let format = if APPLE.iter().all(|n| has(n)) && !edge_only.iter().any(|n| has(n)) {
        ImportFormat::Apple
    } else if EDGE_REQUIRED.iter().all(|n| has(n)) && !apple_only.iter().any(|n| has(n)) {
        ImportFormat::Edge
    } else {
        return Err(ImportError::UnknownFormat {
            columns: header.len(),
        });
    };
    let known: Vec<&'static str> = match format {
        ImportFormat::Edge => EDGE_REQUIRED
            .iter()
            .copied()
            .chain([EDGE_OPTIONAL])
            .collect(),
        ImportFormat::Apple => APPLE.to_vec(),
    };
    let mut names = vec![None; header.len()];
    let mut extras = Vec::new();
    for (i, h) in norm.iter().enumerate() {
        match known.iter().find(|k| k.eq_ignore_ascii_case(h)) {
            Some(k) => {
                if names.contains(&Some(*k)) {
                    return Err(ImportError::DuplicateColumn {
                        column: Column::Named(k),
                    });
                }
                names[i] = Some(*k);
            }
            // Cut to 64 characters: a name for the preview, not data.
            None => extras.push(header[i].trim().chars().take(64).collect()),
        }
    }
    let pos = |n: &'static str| names.iter().position(|x| *x == Some(n)).map(|i| (i, n));
    // The required columns were checked above, so every `pos` of one is `Some`; `UnknownFormat` is
    // only a fallback that can't happen.
    let req = |n: &'static str| {
        pos(n).ok_or(ImportError::UnknownFormat {
            columns: header.len(),
        })
    };
    let layout = match format {
        ImportFormat::Edge => Layout {
            format,
            width: header.len(),
            title: req("name")?,
            url: req("url")?,
            username: req("username")?,
            password: req("password")?,
            notes: pos(EDGE_OPTIONAL),
            otp: None,
            names,
        },
        ImportFormat::Apple => Layout {
            format,
            width: header.len(),
            title: req("Title")?,
            url: req("URL")?,
            username: req("Username")?,
            password: req("Password")?,
            notes: Some(req("Notes")?),
            otp: Some(req("OTPAuth")?),
            names,
        },
    };
    Ok((layout, extras))
}

// ---------------------------------------------------------------------------------------------------

/// RFC 4180 records over a borrowed buffer, one cell at a time into a zeroizing scratch buffer.
struct Records<'a> {
    rdr: Reader,
    input: &'a [u8],
    pos: usize,
    scratch: Zeroizing<Vec<u8>>,
    /// Row number of the last record returned (header = 1).
    row: u32,
}

/// What the tokenizer hands back per cell: the raw bytes, still undecoded.
type RawCell = Zeroizing<Vec<u8>>;

impl<'a> Records<'a> {
    fn new(input: &'a [u8]) -> Self {
        // RFC 4180: `,` delimiter, `"` quoting with `""` as the escape, no comments. `Terminator::CRLF`
        // accepts CR, LF and CRLF (§1.4); blank lines between records are skipped.
        let rdr = ReaderBuilder::new()
            .delimiter(b',')
            .quote(b'"')
            .double_quote(true)
            .escape(None)
            .comment(None)
            .quoting(true)
            .terminator(Terminator::CRLF)
            .build();
        Self {
            rdr,
            input,
            pos: 0,
            // A cell can't be longer than the input, so the scratch buffer never grows (no
            // reallocation leaves a copy behind). +1 so an empty input still gets a slice.
            scratch: Zeroizing::new(vec![0u8; input.len() + 1]),
            row: 0,
        }
    }

    /// Reads the next record into `cells` (cleared first). `Ok(false)` at the end of the input.
    fn next(&mut self, cells: &mut Vec<RawCell>) -> Result<bool, ImportError> {
        cells.clear();
        let mut out = 0usize;
        let mut start = self.pos;
        loop {
            let (res, nin, nout) = self
                .rdr
                .read_field(&self.input[self.pos..], &mut self.scratch[out..]);
            self.pos += nin;
            out += nout;
            match res {
                // The whole rest of the input was given, so this means "consumed"; the next call gets
                // an empty slice, which csv-core reads as end of input.
                ReadFieldResult::InputEmpty => {}
                ReadFieldResult::OutputFull => {
                    // Can't happen (the scratch buffer is as long as the input); refuse rather than
                    // grow it.
                    return Err(ImportError::FieldCount {
                        row: self.row + 1,
                        expected: 0,
                        found: cells.len(),
                    });
                }
                ReadFieldResult::Field { record_end } => {
                    if cells.is_empty() {
                        self.row = self.row.saturating_add(1);
                    }
                    if self.pos == self.input.len() && !closed_at_eof(&self.input[start..self.pos])
                    {
                        return Err(ImportError::UnterminatedQuote {
                            row: self.row,
                            column: Column::Index(cells.len()),
                        });
                    }
                    let mut cell = Zeroizing::new(Vec::with_capacity(out));
                    cell.extend_from_slice(&self.scratch[..out]);
                    self.scratch[..out].zeroize();
                    cells.push(cell);
                    out = 0;
                    start = self.pos;
                    if record_end {
                        return Ok(true);
                    }
                }
                ReadFieldResult::End => return Ok(false),
            }
        }
    }
}

/// Whether the last cell of the file, given as its raw bytes, is not cut off inside quotes. csv-core
/// silently closes an open quote at end of input; a truncated export (§1.4) must be refused instead.
/// Leading terminators are blank lines csv-core skipped; trailing ones end the record. A quoted cell is
/// closed when, after its opening quote, it ends in an odd number of quotes (`""` is an escaped quote).
fn closed_at_eof(raw: &[u8]) -> bool {
    let is_term = |b: &u8| *b == b'\r' || *b == b'\n';
    let start = raw.iter().position(|b| !is_term(b)).unwrap_or(raw.len());
    let end = raw
        .iter()
        .rposition(|b| !is_term(b))
        .map_or(start, |i| i + 1);
    let cell = &raw[start..end.max(start)];
    match cell.split_first() {
        Some((b'"', body)) => body.iter().rev().take_while(|b| **b == b'"').count() % 2 == 1,
        _ => true,
    }
}

/// Decodes one cell, consuming (and wiping) the raw bytes. `None` if it isn't valid UTF-8.
fn decode(mut raw: RawCell, encoding: TextEncoding) -> Option<Zeroizing<String>> {
    match encoding {
        TextEncoding::Utf8 => {
            let bytes = core::mem::take(&mut *raw);
            match String::from_utf8(bytes) {
                Ok(s) => Some(Zeroizing::new(s)),
                Err(e) => {
                    let mut bytes = e.into_bytes();
                    bytes.zeroize();
                    None
                }
            }
        }
        TextEncoding::Windows1250 => Some(cp1250::decode(&raw)),
    }
}

fn into_secret(s: Zeroizing<String>) -> SecretString {
    SecretString::from_str_copy(&s)
}

/// See [`super::parse_csv`].
pub(super) fn parse(file: SecretBytes, encoding: TextEncoding) -> Result<ParsedCsv, ImportError> {
    if file.len() > MAX_FILE_BYTES {
        return Err(ImportError::TooLarge);
    }
    let bytes = file.expose_secret();
    let bytes = bytes.strip_prefix(BOM).unwrap_or(bytes);
    let mut records = Records::new(bytes);
    let mut cells = Vec::new();

    if !records.next(&mut cells)? {
        return Err(ImportError::NoHeader);
    }
    let mut header = Vec::with_capacity(cells.len());
    let mut bad = Vec::new();
    for (i, c) in cells.drain(..).enumerate() {
        match decode(c, encoding) {
            Some(s) => header.push(s),
            None => {
                bad.push(CellRef {
                    row: 1,
                    column: Column::Index(i),
                });
                header.push(Zeroizing::new(String::new()));
            }
        }
    }
    if !bad.is_empty() {
        // Without a readable header the format can't be told; report the header cells only.
        return Err(ImportError::NotUtf8 {
            cells: bad,
            more: false,
        });
    }
    let (layout, extra_columns) = detect(&header)?;

    let mut rows = Vec::new();
    let mut more = false;
    let mut data_rows = 0usize;
    let name_column = |e: ImportError| match e {
        ImportError::UnterminatedQuote {
            row,
            column: Column::Index(i),
        } => ImportError::UnterminatedQuote {
            row,
            column: layout.column(i),
        },
        e => e,
    };
    while records.next(&mut cells).map_err(name_column)? {
        let row = records.row;
        data_rows += 1;
        if data_rows > MAX_ROWS {
            return Err(ImportError::TooManyRows);
        }
        if cells.len() != layout.width {
            return Err(ImportError::FieldCount {
                row,
                expected: layout.width,
                found: cells.len(),
            });
        }
        let mut decoded: Vec<Zeroizing<String>> = Vec::with_capacity(cells.len());
        for (i, c) in cells.drain(..).enumerate() {
            match decode(c, encoding) {
                Some(s) => decoded.push(s),
                None => {
                    if bad.len() < MAX_REPORTED_CELLS {
                        bad.push(CellRef {
                            row,
                            column: layout.column(i),
                        });
                    } else {
                        more = true;
                    }
                    decoded.push(Zeroizing::new(String::new()));
                }
            }
        }
        if !bad.is_empty() {
            // Keep scanning so the error lists every affected row, but stop building rows.
            rows.clear();
            continue;
        }
        let mut take = |i: usize| core::mem::take(&mut decoded[i]);
        rows.push(Row {
            row,
            title: take(layout.title.0),
            url: take(layout.url.0),
            username: take(layout.username.0),
            password: into_secret(take(layout.password.0)),
            notes: into_secret(layout.notes.map(|(i, _)| take(i)).unwrap_or_default()),
            otp_uri: into_secret(layout.otp.map(|(i, _)| take(i)).unwrap_or_default()),
        });
    }
    if !bad.is_empty() {
        return Err(ImportError::NotUtf8 { cells: bad, more });
    }
    Ok(ParsedCsv {
        format: layout.format,
        rows,
        extra_columns,
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    fn parse_str(s: &str) -> Result<ParsedCsv, ImportError> {
        parse(SecretBytes::from_slice(s.as_bytes()), TextEncoding::Utf8)
    }

    #[test]
    fn closed_at_eof_cases() {
        for (raw, closed) in [
            (&b"abc"[..], true),
            (b"\"abc\"", true),
            (b"\"abc\"\r\n", true),
            (b"\"\"", true),
            (b"\"", false),
            (b"\"abc", false),
            (b"\"abc\n", false),
            (b"\"ab\"\"", false),
            (b"\"ab\"\"\"", true),
            (b"\n\n\"x\"\n", true),
            (b"", true),
        ] {
            assert_eq!(
                closed_at_eof(raw),
                closed,
                "{:?}",
                String::from_utf8_lossy(raw)
            );
        }
    }

    #[test]
    fn row_numbers_skip_blank_lines() {
        let p = parse_str("name,url,username,password\n\n\na,,u,p1\r\nb,,u,p2\r\r").unwrap();
        let rows: Vec<u32> = p.rows.iter().map(|r| r.row).collect();
        assert_eq!(rows, [2, 3]);
        assert_eq!(p.format(), ImportFormat::Edge);
    }

    #[test]
    fn header_detection() {
        assert_eq!(
            parse_str(" NAME ,Url,USERNAME,password,Note\n")
                .unwrap()
                .format(),
            ImportFormat::Edge
        );
        assert_eq!(
            parse_str("title,url,username,password,notes,otpauth\n")
                .unwrap()
                .format(),
            ImportFormat::Apple
        );
        // Columns of both formats: ambiguous.
        assert!(matches!(
            parse_str("name,url,username,password,Title\n"),
            Err(ImportError::UnknownFormat { columns: 5 })
        ));
        // Apple without OTPAuth is not the spec's set.
        assert!(matches!(
            parse_str("Title,URL,Username,Password,Notes\n"),
            Err(ImportError::UnknownFormat { .. })
        ));
        assert!(matches!(
            parse_str("name,url,username,password,PASSWORD\n"),
            Err(ImportError::DuplicateColumn {
                column: Column::Named("password")
            })
        ));
        let p = parse_str("name,url,username,password,extra one,\n").unwrap();
        assert_eq!(p.extra_columns(), ["extra one", ""]);
    }

    #[test]
    fn debug_shows_no_cells() {
        let p = parse_str("name,url,username,password\nsecret-title,,user,pw-synthetic\n").unwrap();
        let d = format!("{p:?}");
        assert!(
            !d.contains("secret-title") && !d.contains("pw-synthetic"),
            "{d}"
        );
    }
}
