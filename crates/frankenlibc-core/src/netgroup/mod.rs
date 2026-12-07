//! `<netgroup.h>` — /etc/netgroup triple parser.
//!
//! Pure-safe Rust port of the byte-slice logic that previously lived
//! inline in frankenlibc-abi/src/unistd_abi.rs::parse_netgroup_triples.
//!
//! `/etc/netgroup` line shape:
//!   `<groupname> (<host>,<user>,<domain>) (<host>,<user>,<domain>) ...`
//!
//! Fields within parentheses can be empty (denoting a wildcard). Group
//! lines may also include other group names as bare tokens (group
//! references).
//!
//! [`parse_netgroup_triples`] returns only the triples written in the group's
//! first logical record and IGNORES those references. It used to claim that
//! matched "the minimal glibc files-backend behavior"; it does not — see
//! [`expand_netgroup`], which follows them the way the incumbent does.

use std::borrow::Cow;
use std::ops::Range;

/// One item recognized by GNU's incremental netgroup parser. All offsets
/// refer to the caller's input; parsing itself never changes that input.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum NetgroupLineItem {
    /// A nested group aliases its source token. The ABI terminates the token
    /// in place and consumes one separator, if present, without using scratch.
    Group { name: Range<usize>, consumed: usize },
    /// A triple copies its whole body, including otherwise ignored whitespace,
    /// followed by NUL. `fields` name the non-whitespace values within it.
    Triple {
        body: Range<usize>,
        commas: [usize; 2],
        fields: [Range<usize>; 3],
        consumed: usize,
    },
}

/// Parse one `_nss_netgroup_parseline` item, stopping at the first NUL.
///
/// The GNU netgroup contract permits triples and nested group references.
/// This private helper's cursor, scratch-size, and malformed-input behavior
/// are measured against the live GNU entrypoint by the ABI differential test.
/// A malformed triple and an exhausted line both return `None`; the caller's
/// `first` flag distinguishes NOTFOUND from end-of-enumeration RETURN.
/// Delimiters are found in order: first comma, second comma, then `)`. Thus
/// commas after the second one remain part of the domain field.
#[must_use]
pub fn parse_netgroup_line_item(input: &[u8]) -> Option<NetgroupLineItem> {
    let end = input
        .iter()
        .position(|&byte| byte == 0)
        .unwrap_or(input.len());
    parse_item(&input[..end])
}

// A files cursor locates the terminating NUL once, so visiting every member
// of a large logical record stays linear in the size of the record.
fn parse_item(input: &[u8]) -> Option<NetgroupLineItem> {
    fn space(byte: u8) -> bool {
        byte.is_ascii_whitespace() || byte == b'\x0b'
    }

    let start = input.iter().position(|&byte| !space(byte))?;
    if input[start] != b'(' {
        let end = input[start..]
            .iter()
            .position(|&byte| space(byte))
            .map_or(input.len(), |length| start + length);
        return Some(NetgroupLineItem::Group {
            name: start..end,
            consumed: end + usize::from(end < input.len()),
        });
    }

    let body_start = start + 1;
    let comma1 = body_start + input[body_start..].iter().position(|&byte| byte == b',')?;
    let comma2 = comma1 + 1 + input[comma1 + 1..].iter().position(|&byte| byte == b',')?;
    let close = comma2 + 1 + input[comma2 + 1..].iter().position(|&byte| byte == b')')?;
    let fields = [body_start..comma1, comma1 + 1..comma2, comma2 + 1..close].map(|range| {
        let start = range.start
            + input[range.clone()]
                .iter()
                .position(|&byte| !space(byte))
                .unwrap_or(range.len());
        let end = start
            + input[start..range.end]
                .iter()
                .position(|&byte| space(byte))
                .unwrap_or(range.end - start);
        start..end
    });
    Some(NetgroupLineItem::Triple {
        body: body_start..close,
        commas: [comma1, comma2],
        fields,
        consumed: close + 1,
    })
}

/// Parsed netgroup triple.
///
/// All three fields are owned byte vectors. An empty field denotes a
/// wildcard (matches anything).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct NetgroupTriple {
    pub host: Vec<u8>,
    pub user: Vec<u8>,
    pub domain: Vec<u8>,
}

/// Parse triples for the named group from a /etc/netgroup buffer.
///
/// Returns an empty `Vec` when `group` is not present. The first definition
/// wins, including an empty one; backslash-newline continues its body. Group
/// names start at the beginning of a physical line and match byte-exactly.
/// A `#` in the body is an ordinary reference token, not an inline comment.
///
/// Each `(host,user,domain)` triple is extracted as it appears;
/// per-field whitespace delimits the value. Both commas must be present.
pub fn parse_netgroup_triples(content: &[u8], group: &[u8]) -> Vec<NetgroupTriple> {
    netgroup_record(content, group).map_or_else(Vec::new, |record| record.triples)
}

/// Whether the files backend knows this group, including an empty group.
///
/// NSS distinguishes a present group with no triples (SUCCESS) from a missing
/// group (NOTFOUND). Both expand to an empty vector, so callers must not infer
/// the lookup status from the expanded members.
#[must_use]
pub fn contains_netgroup(content: &[u8], group: &[u8]) -> bool {
    netgroup_file_body(content, group).is_some()
}

/// One files record before nested names are resolved through NSS.
/// A present empty record is distinct from a missing group.
pub struct NetgroupRecord {
    pub triples: Vec<NetgroupTriple>,
    pub groups: Vec<Vec<u8>>,
}

/// Read one logical record without assigning a backend to its nested groups.
/// The ABI dispatcher resolves those names using its captured NSS policy.
pub fn netgroup_record(content: &[u8], group: &[u8]) -> Option<NetgroupRecord> {
    let mut cursor = NetgroupFileCursor::open(content, group)?;
    let mut record = NetgroupRecord {
        triples: Vec::new(),
        groups: Vec::new(),
    };
    while let Ok(Some(member)) = cursor.next_member(usize::MAX) {
        match member {
            NetgroupFileMember::Triple(triple) => record.triples.push(triple),
            NetgroupFileMember::Group(name) => record.groups.push(name),
        }
    }
    Some(record)
}

/// A single files record, read incrementally in its original token order.
pub struct NetgroupFileCursor {
    line: Vec<u8>,
    offset: usize,
}

/// A tuple or unresolved group name yielded by the files provider.
#[derive(Debug)]
pub enum NetgroupFileMember {
    Triple(NetgroupTriple),
    Group(Vec<u8>),
}

/// The caller must retry the same item with at least this many scratch bytes.
#[derive(Debug)]
pub struct NetgroupBufferTooSmall(pub usize);

impl NetgroupFileCursor {
    pub fn open(content: &[u8], group: &[u8]) -> Option<Self> {
        let mut line = netgroup_file_body(content, group)?.into_owned();
        if let Some(end) = line.iter().position(|&byte| byte == 0) {
            line.truncate(end);
        }
        Some(Self { line, offset: 0 })
    }

    /// Only a successful read advances the cursor. GNU charges the entire
    /// tuple body (including discarded whitespace) plus its terminating NUL.
    /// A nested group aliases the source line and needs no scratch bytes.
    pub fn next_member(
        &mut self,
        capacity: usize,
    ) -> Result<Option<NetgroupFileMember>, NetgroupBufferTooSmall> {
        let input = &self.line[self.offset..];
        let Some(item) = parse_item(input) else {
            return Ok(None);
        };
        let (member, consumed) = match item {
            NetgroupLineItem::Group { name, consumed } => {
                (NetgroupFileMember::Group(input[name].to_vec()), consumed)
            }
            NetgroupLineItem::Triple {
                body,
                fields,
                consumed,
                ..
            } => {
                let needed = body.len() + 1;
                if needed > capacity {
                    return Err(NetgroupBufferTooSmall(needed));
                }
                let [host, user, domain] = fields.map(|field| input[field].to_vec());
                (
                    NetgroupFileMember::Triple(NetgroupTriple { host, user, domain }),
                    consumed,
                )
            }
        };
        self.offset += consumed;
        Ok(Some(member))
    }
}

/// Select the first complete logical record for a name. Every record's
/// continuation chain is consumed before considering the next name, even when
/// the record is unrelated or looks like a comment. Otherwise a continued line
/// could become a false independent group. GNU's files backend keeps the name
/// on the first physical line and treats body continuation boundaries as spaces.
pub fn netgroup_file_body<'a>(content: &'a [u8], group: &[u8]) -> Option<Cow<'a, [u8]>> {
    if group.is_empty() {
        return None;
    }

    let mut start = 0;
    while start < content.len() {
        let first_end = physical_line_end(content, start);
        let first = &content[start..first_end];
        let name_end = first
            .iter()
            .position(u8::is_ascii_whitespace)
            .unwrap_or(first.len());
        let mut end = first_end;
        while end < content.len() && end > start && content[end - 1] == b'\\' {
            end = physical_line_end(content, end + 1);
        }
        let next = if end < content.len() { end + 1 } else { end };

        if name_end != 0 && netgroup_name_matches(&first[..name_end], group) {
            let body = &content[start + name_end..next];
            if end == first_end {
                return Some(Cow::Borrowed(body));
            }
            // Joining only shortens the source span; capacity is bounded by
            // the input length, and unrelated records never allocate a body.
            let mut joined = Vec::with_capacity(body.len());
            let mut cursor = 0;
            while cursor < body.len() {
                if body[cursor] == b'\\' && cursor + 1 < body.len() && body[cursor + 1] == b'\n' {
                    joined.push(b' ');
                    cursor += 2;
                } else {
                    joined.push(body[cursor]);
                    cursor += 1;
                }
            }
            return Some(Cow::Owned(joined));
        }
        start = next;
    }
    None
}

fn physical_line_end(content: &[u8], start: usize) -> usize {
    content[start..]
        .iter()
        .position(|&byte| byte == b'\n')
        .map_or(content.len(), |length| start + length)
}

/// Expand a netgroup, following NESTED GROUP REFERENCES.
///
/// A /etc/netgroup line may name other groups as bare tokens beside its
/// parenthesised triples, and their members belong to this group too.
/// [`parse_netgroup_triples`] ignores those tokens; this walks them.
///
/// glibc DOES follow them, which is measurable without an /etc/netgroup file:
/// `_nss_netgroup_parseline` tests the token's first byte against `'('`
/// (libc.so.6 at +0x6a) and, when it is not a paren, scans the bare token and
/// stores `type = 1` — `group_val` in glibc's `struct __netgrent` — together
/// with the name pointer, returning success. The caller then expands it, which
/// is what `innetgr`'s malloc/free worklist is for. fl's doc previously claimed
/// ignoring these tokens "matches the minimal glibc files-backend behavior";
/// the incumbent's own code refutes that.
///
/// CYCLES ARE THE REASON FOR THE VISITED SET, not defensive habit: netgroup
/// references may legitimately form a cycle (`a` names `b`, `b` names `a`), and
/// glibc keeps a "known groups" list for exactly this. Without one this walk
/// would not terminate.
///
/// Group names are matched byte-exactly, the same rule
/// [`parse_netgroup_triples`] uses for the top-level name.
#[must_use]
pub fn expand_netgroup(content: &[u8], group: &[u8]) -> Vec<NetgroupTriple> {
    let mut out = Vec::new();
    let mut visited: Vec<Vec<u8>> = Vec::new();
    let mut pending: Vec<Vec<u8>> = vec![group.to_vec()];

    while let Some(name) = pending.pop() {
        if visited
            .iter()
            .any(|seen| netgroup_name_matches(seen, &name))
        {
            continue;
        }
        visited.push(name.clone());

        if let Some(record) = netgroup_record(content, &name) {
            out.extend(record.triples);
            for nested in record.groups {
                if !visited.contains(&nested) && !pending.contains(&nested) {
                    pending.push(nested);
                }
            }
        }
    }
    out
}

fn netgroup_name_matches(a: &[u8], b: &[u8]) -> bool {
    a == b
}

#[cfg(test)]
mod tests {
    use super::*;

    fn t(host: &[u8], user: &[u8], domain: &[u8]) -> NetgroupTriple {
        NetgroupTriple {
            host: host.to_vec(),
            user: user.to_vec(),
            domain: domain.to_vec(),
        }
    }

    #[test]
    fn incremental_parser_retains_source_offsets_and_delimiter_order() {
        let input = b" \x0b(host)part, user ignored,domain,extra) next";
        let Some(NetgroupLineItem::Triple {
            body,
            commas,
            fields,
            consumed,
        }) = parse_netgroup_line_item(input)
        else {
            panic!("complete triple must parse");
        };
        assert_eq!(&input[body], b"host)part, user ignored,domain,extra");
        assert_eq!(
            fields.map(|range| &input[range]),
            [b"host)part".as_slice(), b"user", b"domain,extra"]
        );
        assert_eq!(commas.map(|offset| input[offset]), [b',', b',']);
        assert_eq!(&input[consumed..], b" next");

        assert_eq!(
            parse_netgroup_line_item(b"\x0bchild\x0bnext"),
            Some(NetgroupLineItem::Group {
                name: 1..6,
                consumed: 7
            })
        );
        assert_eq!(
            parse_netgroup_line_item(b"child\0ignored"),
            Some(NetgroupLineItem::Group {
                name: 0..5,
                consumed: 5
            })
        );
    }

    #[test]
    fn incremental_parser_requires_complete_triples_and_preserves_wildcards() {
        for input in [
            b"".as_slice(),
            b" \t\n\x0b",
            b"()",
            b"(h)",
            b"(h,u)",
            b"(h,u,",
            b"(h,u\0,d)",
        ] {
            assert_eq!(parse_netgroup_line_item(input), None, "{input:?}");
        }
        let Some(NetgroupLineItem::Triple {
            body,
            fields,
            consumed,
            ..
        }) = parse_netgroup_line_item(b"( ,\t, )rest")
        else {
            panic!("wildcard triple must parse");
        };
        assert_eq!(body.len() + 1, 6);
        assert!(fields.iter().all(Range::is_empty));
        assert_eq!(consumed, 7);
    }

    #[test]
    fn parse_single_triple() {
        let content = b"admins (host1,alice,example.com)\n";
        let r = parse_netgroup_triples(content, b"admins");
        assert_eq!(r, vec![t(b"host1", b"alice", b"example.com")]);
    }

    #[test]
    fn lookup_distinguishes_empty_missing_and_nested_only_groups() {
        let content = b"# absent\nempty # no triples\nparent child\nchild (h,u,d)\n";
        assert!(contains_netgroup(content, b"empty"));
        assert!(expand_netgroup(content, b"empty").is_empty());
        assert!(contains_netgroup(content, b"parent"));
        assert_eq!(
            expand_netgroup(content, b"parent"),
            vec![t(b"h", b"u", b"d")]
        );
        for missing in [b"absent".as_slice(), b"Empty", b"", b"chil"] {
            assert!(!contains_netgroup(content, missing));
        }
    }

    #[test]
    fn parse_multiple_triples() {
        let content = b"team (h1,u1,d1) (h2,u2,d2) (h3,u3,d3)\n";
        let r = parse_netgroup_triples(content, b"team");
        assert_eq!(
            r,
            vec![
                t(b"h1", b"u1", b"d1"),
                t(b"h2", b"u2", b"d2"),
                t(b"h3", b"u3", b"d3"),
            ]
        );
    }

    #[test]
    fn parse_empty_fields_are_wildcards() {
        // (host,,) is "any user, any domain on host"
        let content = b"x (h,,)\n";
        let r = parse_netgroup_triples(content, b"x");
        assert_eq!(r, vec![t(b"h", b"", b"")]);
    }

    #[test]
    fn parse_all_empty_triple() {
        let content = b"x (,,)\n";
        let r = parse_netgroup_triples(content, b"x");
        assert_eq!(r, vec![t(b"", b"", b"")]);
    }

    #[test]
    fn incomplete_tuples_do_not_create_wildcard_members() {
        for content in [b"x (h)".as_slice(), b"x (h,u)"] {
            assert!(parse_netgroup_triples(content, b"x").is_empty());
            assert!(expand_netgroup(content, b"x").is_empty());
        }
    }

    #[test]
    fn files_cursor_preserves_token_order_and_raw_scratch_footprint() {
        let mut cursor = NetgroupFileCursor::open(b"x child ( h , u , d ) other", b"x").unwrap();
        assert!(
            matches!(cursor.next_member(0), Ok(Some(NetgroupFileMember::Group(g))) if g == b"child")
        );
        assert!(matches!(
            cursor.next_member(6),
            Err(NetgroupBufferTooSmall(12))
        ));
        assert!(matches!(
            cursor.next_member(11),
            Err(NetgroupBufferTooSmall(12))
        ));
        assert!(
            matches!(cursor.next_member(12), Ok(Some(NetgroupFileMember::Triple(v))) if v == t(b"h", b"u", b"d"))
        );
        assert!(
            matches!(cursor.next_member(0), Ok(Some(NetgroupFileMember::Group(g))) if g == b"other")
        );
        assert!(matches!(cursor.next_member(0), Ok(None)));
    }

    #[test]
    fn parse_strips_field_whitespace() {
        let content = b"x ( host , user , domain )\n";
        let r = parse_netgroup_triples(content, b"x");
        assert_eq!(r, vec![t(b"host", b"user", b"domain")]);
    }

    #[test]
    fn parse_hash_reference_tokens_without_triples() {
        let content = b"x (h,u,d) # this is a comment\n";
        let r = parse_netgroup_triples(content, b"x");
        assert_eq!(r, vec![t(b"h", b"u", b"d")]);
    }

    #[test]
    fn parse_hash_is_not_an_inline_comment_delimiter() {
        let content = b"x (h,u,d) # (next,user,domain)\n";
        let r = parse_netgroup_triples(content, b"x");
        assert_eq!(r, vec![t(b"h", b"u", b"d"), t(b"next", b"user", b"domain")]);
        // A parenthesized suffix inside a reference is not a new triple.
        let content = b"x (h,u,d) #(bad,bad,bad)\n";
        assert_eq!(
            parse_netgroup_triples(content, b"x"),
            vec![t(b"h", b"u", b"d")]
        );
    }

    #[test]
    fn parse_group_name_comment_has_no_triple_tail() {
        let content = b"x#comment (bad,bad,bad)\n";
        let r = parse_netgroup_triples(content, b"x");
        assert!(r.is_empty());
        assert!(!contains_netgroup(content, b"x"));
        assert_eq!(
            parse_netgroup_triples(content, b"x#comment"),
            vec![t(b"bad", b"bad", b"bad")]
        );
    }

    #[test]
    fn parse_skips_blank_and_comment_lines() {
        let content = b"\n# nothing\n   # also nothing\nx (h,u,d)\n";
        let r = parse_netgroup_triples(content, b"x");
        assert_eq!(r, vec![t(b"h", b"u", b"d")]);
    }

    #[test]
    fn parse_group_name_case_sensitive() {
        let content = b"AdMiNs (h,u,d)\n";
        assert!(parse_netgroup_triples(content, b"admins").is_empty());
        assert_eq!(
            parse_netgroup_triples(content, b"ADMINS"),
            Vec::<NetgroupTriple>::new()
        );
        assert_eq!(
            parse_netgroup_triples(content, b"AdMiNs"),
            vec![t(b"h", b"u", b"d")]
        );
    }

    #[test]
    fn parse_returns_empty_for_unknown_group() {
        let content = b"foo (h,u,d)\n";
        assert!(parse_netgroup_triples(content, b"bar").is_empty());
    }

    #[test]
    fn parse_unclosed_paren_does_not_panic() {
        let content = b"x (h,u,d  \n";
        // Unclosed paren: stop scanning this line; no triples emitted.
        let r = parse_netgroup_triples(content, b"x");
        assert!(r.is_empty());
    }

    #[test]
    fn parse_ignores_bare_group_references() {
        // "x other_group (h,u,d)" — the bare token "other_group"
        // is a group reference; we don't expand it but we DO still
        // emit any inline triples on the same line.
        let content = b"x other_group (h,u,d)\n";
        let r = parse_netgroup_triples(content, b"x");
        assert_eq!(r, vec![t(b"h", b"u", b"d")]);
    }

    #[test]
    fn parse_first_definition_shadows_later_members() {
        let content = b"x (h1,u1,d1)\nx (h2,u2,d2)\n";
        let r = parse_netgroup_triples(content, b"x");
        assert_eq!(r, vec![t(b"h1", b"u1", b"d1")]);
        assert_eq!(expand_netgroup(content, b"x"), r);
        let content = b"x\nx (h2,u2,d2)\n";
        assert!(contains_netgroup(content, b"x"));
        assert!(parse_netgroup_triples(content, b"x").is_empty());
        assert!(expand_netgroup(content, b"x").is_empty());
    }

    #[test]
    fn continued_triples_and_references_share_one_record() {
        let content = b"team (first,u,d) \\\n child \\\n (last,u,d)\nchild (nested,u,d)\n";
        assert_eq!(
            parse_netgroup_triples(content, b"team"),
            vec![t(b"first", b"u", b"d"), t(b"last", b"u", b"d")]
        );
        assert_eq!(
            expand_netgroup(content, b"team"),
            vec![
                t(b"first", b"u", b"d"),
                t(b"last", b"u", b"d"),
                t(b"nested", b"u", b"d"),
            ]
        );
        let swallowed = b"other (first,u,d) \\\nteam (hidden,u,d)\n";
        assert!(!contains_netgroup(swallowed, b"team"));
        assert!(parse_netgroup_triples(swallowed, b"team").is_empty());
        assert!(expand_netgroup(swallowed, b"team").is_empty());
    }

    #[test]
    fn continuation_boundaries_and_comment_records_do_not_create_groups() {
        for content in [
            b"# comment \\\nteam (hidden,u,d)\n".as_slice(),
            b"# comment \\\n \\\nteam (hidden,u,d)\n".as_slice(),
            b" team (hidden,u,d)\n".as_slice(),
            b"\tteam (hidden,u,d)\n".as_slice(),
        ] {
            assert!(!contains_netgroup(content, b"team"));
            assert!(expand_netgroup(content, b"team").is_empty());
        }
        for content in [
            b"team (first,u,d) \\ \n (hidden,u,d)\n".as_slice(),
            b"team (first,u,d) \\\r\n (hidden,u,d)\n".as_slice(),
            b"team (first,u,d) \\\n\n (hidden,u,d)\n".as_slice(),
        ] {
            assert_eq!(
                expand_netgroup(content, b"team"),
                vec![t(b"first", b"u", b"d")]
            );
        }
        for content in [
            b"team (first,u,d) \\\n".as_slice(),
            b"team (first,u,d) \\".as_slice(),
        ] {
            assert_eq!(
                expand_netgroup(content, b"team"),
                vec![t(b"first", b"u", b"d")]
            );
        }
    }

    #[test]
    fn continued_references_keep_lifo_order_and_cycle_detection() {
        let content = b"root (root,u,d) \\\n first \\\n second\nfirst root (first,u,d)\nsecond first (second,u,d)\nsecond (hidden,u,d)\n";
        assert_eq!(
            expand_netgroup(content, b"root"),
            vec![
                t(b"root", b"u", b"d"),
                t(b"second", b"u", b"d"),
                t(b"first", b"u", b"d"),
            ]
        );
    }

    #[test]
    fn continuation_is_whitespace_and_preserves_non_utf8_bytes() {
        let content = b"g\xff (bu\\\nild,alice,domain) \\\n (h\x80,\\\nuser,domain)\n";
        assert!(contains_netgroup(content, b"g\xff"));
        assert_eq!(
            expand_netgroup(content, b"g\xff"),
            vec![
                t(b"bu", b"alice", b"domain"),
                t(b"h\x80", b"user", b"domain"),
            ]
        );
    }

    #[test]
    fn one_record_preserves_nested_names_for_nss_dispatch() {
        let content = b"root first (host,user,domain) second first\nempty\n";
        let record = netgroup_record(content, b"root").expect("present group");
        assert_eq!(record.triples, vec![t(b"host", b"user", b"domain")]);
        assert_eq!(
            record.groups,
            vec![b"first".to_vec(), b"second".to_vec(), b"first".to_vec()]
        );
        let empty = netgroup_record(content, b"empty").expect("present empty group");
        assert!(empty.triples.is_empty());
        assert!(empty.groups.is_empty());
        assert!(netgroup_record(content, b"missing").is_none());
    }

    #[test]
    fn parse_real_world_line() {
        let content =
            b"trusted (apollo,alice,example.org) (zeus,bob,example.org) (-,carol,example.org)\n";
        let r = parse_netgroup_triples(content, b"trusted");
        assert_eq!(r.len(), 3);
        assert_eq!(r[2].host, b"-");
        assert_eq!(r[2].user, b"carol");
        assert_eq!(r[2].domain, b"example.org");
    }

    #[test]
    fn parse_handles_tab_separated_input() {
        let content = b"team\t(h,u,d)\n";
        let r = parse_netgroup_triples(content, b"team");
        assert_eq!(r, vec![t(b"h", b"u", b"d")]);
    }
}
