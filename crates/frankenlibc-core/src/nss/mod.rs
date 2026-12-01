//! Name Service Switch dispatch policy for passwd, group, shadow, initgroups
//! services, protocols, networks, RPC, netgroup and Secure RPC publickey databases.
//!
//! Clean-room from the GNU libc manual ("The NSS Configuration File",
//! "Actions in the NSS configuration") and behaviour measured against glibc
//! 2.39 with a dlopen'ed test service module (`tests/integration/
//! fixture_nss_module_lib.c`, driven by `fixture_nss_modules.c` under a
//! bind-mounted nsswitch.conf). This module is pure policy: it parses the
//! configuration and decides which source answers. Running a source -- the
//! native files backend or a `libnss_<service>.so.2` module -- is the ABI
//! layer's job.
//!
//! Measured rules encoded here:
//! - A database line lists sources in order, each optionally followed by
//!   `[STATUS=ACTION ...]` blocks (`!STATUS` negates; case-insensitive). The
//!   default actions are SUCCESS=return, everything else continue.
//! - The last line for a database wins; a missing line means `files` alone,
//!   except that `initgroups` falls back to the `group` line and `shadow` to
//!   the `passwd` line when they have none. Secure RPC's `publickey` default
//!   is `nis nisplus`, measured with modules using the public GNU NSS ABI.
//!   An explicitly empty line means no sources at all.
//! - `merge` (group database only): a SUCCESS result is held and the next
//!   source's SUCCESS result is merged into it when the group name and gid
//!   both match (members appended, no de-duplication, the first result's
//!   name/password/gid kept). A non-matching or failed later result leaves
//!   the held result in place as that source's SUCCESS, so its SUCCESS action
//!   decides what happens next.
//! - initgroups sources from the `group:` line never stop on SUCCESS: every
//!   source is consulted unless a non-SUCCESS status maps to `return`. An
//!   explicit `initgroups:` line honours all actions, including the default
//!   SUCCESS=return. Each source's gids are appended and
//!   any gid already contributed by an EARLIER source (or the base group) is
//!   removed by moving the segment's last gid into its slot and re-checking
//!   that slot.

pub mod compat;

/// A service's answer, as an NSS module reports it (`enum nss_status`).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Status {
    Success,
    NotFound,
    Unavailable,
    TryAgain,
}

impl Status {
    const ALL: [Self; 4] = [
        Self::Success,
        Self::NotFound,
        Self::Unavailable,
        Self::TryAgain,
    ];

    fn index(self) -> usize {
        match self {
            Self::Success => 0,
            Self::NotFound => 1,
            Self::Unavailable => 2,
            Self::TryAgain => 3,
        }
    }

    fn parse(token: &[u8]) -> Option<Self> {
        [b"success".as_slice(), b"notfound", b"unavail", b"tryagain"]
            .iter()
            .position(|name| token.eq_ignore_ascii_case(name))
            .map(|index| Self::ALL[index])
    }

    /// Map the four ordinary module statuses. Stateful netgroup dispatch
    /// handles `NSS_STATUS_RETURN` (2) through `Service::return_action` before
    /// using this classification. Other unexpected values are unavailable.
    pub fn from_raw(raw: i32) -> Self {
        match raw {
            1 => Self::Success,
            0 => Self::NotFound,
            -2 => Self::TryAgain,
            _ => Self::Unavailable,
        }
    }
}

/// What the switch does after a source answers with a given status.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Action {
    Return,
    Continue,
    Merge,
}

/// How a configured source is executed.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum SourceKind {
    /// The native files backend. `compat` has different semantics: its
    /// `+`/`-` directives select and exclude remote accounts, rather than
    /// representing accounts with those literal names.
    Files,
    /// A `libnss_<name>.so.2` service module.
    Module,
}

/// One configured source and its status actions.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Service {
    name: Vec<u8>,
    actions: [Action; 4],
    return_action: Action,
}

impl Service {
    fn new(name: &[u8]) -> Self {
        Self {
            name: name.to_vec(),
            actions: [
                Action::Return,
                Action::Continue,
                Action::Continue,
                Action::Continue,
            ],
            return_action: Action::Return,
        }
    }

    /// Preserve a parsed hosts policy when using the shared enumeration
    /// state machine. Keyed hosts lookup keeps its own merge semantics.
    pub(crate) fn from_actions(name: &[u8], actions: [Action; 4], return_action: Action) -> Self {
        Self {
            name: name.to_vec(),
            actions,
            return_action,
        }
    }

    /// The service name as written (`files`, `sss`, `systemd`, ...).
    pub fn name(&self) -> &[u8] {
        &self.name
    }

    pub fn kind(&self) -> SourceKind {
        match self.name.as_slice() {
            b"files" => SourceKind::Files,
            _ => SourceKind::Module,
        }
    }

    pub fn action(&self, status: Status) -> Action {
        self.actions[status.index()]
    }

    /// Action for the stateful netgroup module's `NSS_STATUS_RETURN` status.
    /// It stops by default, but a negated ordinary-status clause also applies
    /// to this distinct status, as GNU's switch configuration specifies.
    pub fn return_action(&self) -> Action {
        self.return_action
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ParseError;

/// The databases this policy engine dispatches.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Database {
    Passwd,
    Group,
    Shadow,
    Gshadow,
    Initgroups,
    Publickey,
    Services,
    Protocols,
    Networks,
    Ethers,
    Rpc,
    Netgroup,
    Aliases,
    PasswdCompat,
    GroupCompat,
    ShadowCompat,
}

impl Database {
    fn key(self) -> &'static [u8] {
        match self {
            Self::Passwd => b"passwd",
            Self::Group => b"group",
            Self::Shadow => b"shadow",
            Self::Gshadow => b"gshadow",
            Self::Initgroups => b"initgroups",
            Self::Publickey => b"publickey",
            Self::Services => b"services",
            Self::Protocols => b"protocols",
            Self::Networks => b"networks",
            Self::Ethers => b"ethers",
            Self::Rpc => b"rpc",
            Self::Netgroup => b"netgroup",
            Self::Aliases => b"aliases",
            Self::PasswdCompat => b"passwd_compat",
            Self::GroupCompat => b"group_compat",
            Self::ShadowCompat => b"shadow_compat",
        }
    }

    fn default_services(self) -> Vec<Service> {
        match self {
            Self::Publickey => vec![Service::new(b"nis"), Service::new(b"nisplus")],
            Self::PasswdCompat | Self::GroupCompat | Self::ShadowCompat => {
                vec![Service::new(b"nis")]
            }
            _ => vec![Service::new(b"files")],
        }
    }
}

/// The source list of one database, resolved from an nsswitch.conf image.
///
/// `None` content (no readable file) and a file without a line for the
/// database both mean its built-in default: `nis nisplus` for publickey,
/// `nis` for the compat backing databases, and `files` for ordinary accounts.
/// A malformed line is skipped as if absent,
/// so an earlier well-formed line can still apply.
pub fn services_for(config: Option<&[u8]>, database: Database) -> Vec<Service> {
    let Some(config) = config else {
        return database.default_services();
    };
    if let Some(services) = parse_database(config, database.key()) {
        return services;
    }
    let fallback = match database {
        Database::Initgroups => Some(Database::Group),
        Database::Shadow => Some(Database::Passwd),
        Database::Passwd
        | Database::Group
        | Database::Gshadow
        | Database::Publickey
        | Database::Services
        | Database::Protocols
        | Database::Networks
        | Database::Ethers
        | Database::Rpc
        | Database::Netgroup
        | Database::Aliases
        | Database::PasswdCompat
        | Database::GroupCompat
        | Database::ShadowCompat => None,
    };
    if let Some(fallback) = fallback
        && let Some(services) = parse_database(config, fallback.key())
    {
        return services;
    }
    database.default_services()
}

/// The last well-formed line for `database`, or `None` when there is none.
fn parse_database(config: &[u8], database: &[u8]) -> Option<Vec<Service>> {
    let mut selected = None;
    for line in config.split(|&b| b == b'\n') {
        let line = line.split(|&b| b == b'#').next().unwrap_or_default();
        let Some(colon) = line.iter().position(|&b| b == b':') else {
            continue;
        };
        if line[..colon].trim_ascii() != database {
            continue;
        }
        if let Ok(services) = parse_sources(&line[colon + 1..]) {
            selected = Some(services);
        }
    }
    selected
}

/// Parse one service list, without a database name or configuration-file
/// framing. Runtime NSS overrides use the same source and action grammar as
/// nsswitch.conf, and must reject malformed actions before publishing them.
pub fn parse_sources(line: &[u8]) -> Result<Vec<Service>, ParseError> {
    let mut input = Scanner {
        bytes: line,
        pos: 0,
    };
    let mut services = Vec::new();
    loop {
        input.whitespace();
        if input.end() {
            return Ok(services);
        }
        let name = input.word();
        if name.is_empty()
            || !name
                .iter()
                .all(|b| b.is_ascii_alphanumeric() || matches!(*b, b'_' | b'-' | b'.'))
        {
            return Err(ParseError);
        }
        let mut service = Service::new(name);
        input.whitespace();
        while input.take(b'[') {
            let mut count = 0;
            loop {
                input.whitespace();
                if input.take(b']') {
                    if count == 0 {
                        return Err(ParseError);
                    }
                    break;
                }
                let negate = input.take(b'!');
                input.whitespace();
                let status = Status::parse(input.word()).ok_or(ParseError)?;
                input.whitespace();
                if !input.take(b'=') {
                    return Err(ParseError);
                }
                input.whitespace();
                let token = input.word();
                let action = if token.eq_ignore_ascii_case(b"return") {
                    Action::Return
                } else if token.eq_ignore_ascii_case(b"continue") {
                    Action::Continue
                } else if token.eq_ignore_ascii_case(b"merge") {
                    Action::Merge
                } else {
                    return Err(ParseError);
                };
                for candidate in Status::ALL {
                    if (candidate == status) != negate {
                        service.actions[candidate.index()] = action;
                    }
                }
                if negate {
                    service.return_action = action;
                }
                count += 1;
            }
            input.whitespace();
        }
        services.push(service);
    }
}

struct Scanner<'a> {
    bytes: &'a [u8],
    pos: usize,
}

impl<'a> Scanner<'a> {
    fn end(&self) -> bool {
        self.pos == self.bytes.len()
    }
    fn whitespace(&mut self) {
        while self
            .bytes
            .get(self.pos)
            .is_some_and(u8::is_ascii_whitespace)
        {
            self.pos += 1;
        }
    }
    fn take(&mut self, byte: u8) -> bool {
        if self.bytes.get(self.pos) == Some(&byte) {
            self.pos += 1;
            true
        } else {
            false
        }
    }
    fn word(&mut self) -> &'a [u8] {
        let start = self.pos;
        while self
            .bytes
            .get(self.pos)
            .is_some_and(|b| !b.is_ascii_whitespace() && !matches!(*b, b'[' | b']' | b'=' | b'!'))
        {
            self.pos += 1;
        }
        &self.bytes[start..self.pos]
    }
}

/// One source's answer to a keyed lookup.
#[derive(Debug, PartialEq, Eq)]
pub enum Answer<T> {
    Found(T),
    NotFound,
    /// The source could not be used; carries the errno it reported.
    Unavailable(i32),
    /// A temporary failure; carries the errno it reported.
    TryAgain(i32),
    /// TRYAGAIN with ERANGE: the caller's buffer is too small. The switch
    /// stops here whatever the configured action says.
    BufferTooSmall,
}

impl<T> Answer<T> {
    fn status(&self) -> Status {
        match self {
            Self::Found(_) => Status::Success,
            Self::NotFound => Status::NotFound,
            Self::Unavailable(_) | Self::BufferTooSmall => Status::Unavailable,
            Self::TryAgain(_) => Status::TryAgain,
        }
    }
}

/// Folds a later SUCCESS result into a held one; false when the two do not
/// describe the same entry (the later one is then discarded).
pub type MergeFn<'a, T> = &'a mut dyn FnMut(&mut T, T) -> bool;

/// Run a keyed lookup (`getpwnam`, `getgrgid`, ...) across `services`.
///
/// Pass a [`MergeFn`] for the group database; `None` for databases without
/// merge semantics, where `SUCCESS=merge` fails with `EINVAL` (matching glibc's
/// `nss/getXXbyYY_r.c`) and non-`SUCCESS` `merge` actions act as `return`.
/// An empty source list answers NotFound.
pub fn lookup<T>(
    services: &[Service],
    query: impl FnMut(&Service) -> Answer<T>,
    merge: Option<MergeFn<'_, T>>,
) -> Answer<T> {
    lookup_with_success_policy(services, query, merge, false)
}

/// Resolve a group for `innetgr`, stopping at the first source that knows it.
///
/// GNU membership checks stop on a present group, even if none of its triples
/// matches and even with SUCCESS=continue. Missing groups and source failures
/// still follow their configured actions. `setnetgrent` instead uses [`lookup`]
/// and honours SUCCESS actions too. Measured with a trace NSS module following
/// files, for matching, nonmatching, empty and missing groups.
pub fn lookup_netgroup_membership<T>(
    services: &[Service],
    query: impl FnMut(&Service) -> Answer<T>,
) -> Answer<T> {
    lookup_with_success_policy(services, query, None, true)
}

fn lookup_with_success_policy<T>(
    services: &[Service],
    mut query: impl FnMut(&Service) -> Answer<T>,
    mut merge: Option<MergeFn<'_, T>>,
    first_success_stops: bool,
) -> Answer<T> {
    let mut held: Option<T> = None;
    for (index, service) in services.iter().enumerate() {
        let answer = query(service);
        if matches!(answer, Answer::BufferTooSmall) {
            return Answer::BufferTooSmall;
        }
        if first_success_stops && matches!(answer, Answer::Found(_)) {
            return answer;
        }
        let answer = match held.take() {
            Some(mut kept) => {
                if let (Answer::Found(next), Some(merge)) = (answer, merge.as_mut()) {
                    // A mismatched entry is discarded; `kept` stands either way.
                    let _ = merge(&mut kept, next);
                }
                Answer::Found(kept)
            }
            None => answer,
        };
        let raw_action = service.action(answer.status());
        if matches!(answer, Answer::Found(_)) && raw_action == Action::Merge && merge.is_none() {
            // glibc's nss/getXXbyYY_r.c rejects [SUCCESS=merge] with EINVAL on
            // every database that has no merge function (passwd, shadow,
            // protocols, services, rpc, ...), even on the final source.
            return Answer::Unavailable(22);
        }
        let action = match raw_action {
            Action::Merge if merge.is_none() => Action::Return,
            action => action,
        };
        let is_last = index + 1 == services.len();
        match (answer, action) {
            (Answer::Found(value), Action::Merge) if !is_last => held = Some(value),
            (answer, Action::Return | Action::Merge) => return answer,
            (answer, Action::Continue) if is_last => return answer,
            (_, Action::Continue) => {}
        }
    }
    Answer::NotFound
}

/// Whether enumeration (`getpwent` and friends) moves on to the next source
/// after `service` answered `status` for the current entry.
///
/// SUCCESS normally returns the entry and stays on the same source; a source
/// that is exhausted (NOTFOUND) or unusable hands over to the next one unless
/// its action for that status is `return`, which ends the enumeration.
pub fn enumeration_advances(service: &Service, status: Status) -> bool {
    status != Status::Success && service.action(status) == Action::Continue
}

/// Whether initgroups stops after `service` answered `status`.
///
/// With an explicit `initgroups:` line every action is honoured, so the
/// default SUCCESS=return stops at the first source that found groups. When
/// the sources come from the `group:` line instead, SUCCESS never stops the
/// walk (a compatibility rule measured on glibc 2.39): only a non-SUCCESS
/// status whose action is `return` does.
pub fn initgroups_stops(service: &Service, status: Status, explicit_line: bool) -> bool {
    (explicit_line || status != Status::Success) && service.action(status) == Action::Return
}

/// Whether nsswitch.conf has its own well-formed line for `database`
/// (rather than a fallback or the built-in default).
pub fn has_database_line(config: Option<&[u8]>, database: Database) -> bool {
    config.is_some_and(|config| parse_database(config, database.key()).is_some())
}

/// Append one source's gids to `groups`, dropping any gid that an earlier
/// source (or the base group, `groups[0]`) already contributed: the dropped
/// slot takes the segment's last gid and is examined again.
pub fn append_initgroups_segment(groups: &mut Vec<u32>, segment: &[u32]) {
    let prev = groups.len();
    groups.extend_from_slice(segment);
    let mut cursor = prev;
    while cursor < groups.len() {
        if groups[..prev].contains(&groups[cursor]) {
            groups.swap_remove(cursor);
        } else {
            cursor += 1;
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn line(db: &str, sources: &str) -> Vec<Service> {
        services_for(
            Some(format!("{db}: {sources}\n").as_bytes()),
            match db {
                "passwd" => Database::Passwd,
                "group" => Database::Group,
                "shadow" => Database::Shadow,
                "gshadow" => Database::Gshadow,
                "publickey" => Database::Publickey,
                "services" => Database::Services,
                "protocols" => Database::Protocols,
                "networks" => Database::Networks,
                "rpc" => Database::Rpc,
                "netgroup" => Database::Netgroup,
                "aliases" => Database::Aliases,
                "passwd_compat" => Database::PasswdCompat,
                "group_compat" => Database::GroupCompat,
                "shadow_compat" => Database::ShadowCompat,
                _ => Database::Initgroups,
            },
        )
    }

    fn names(services: &[Service]) -> Vec<&[u8]> {
        services.iter().map(Service::name).collect()
    }

    #[test]
    fn gshadow_has_independent_sources_and_ordinary_status_actions() {
        let config = b"group: group_provider\ngshadow: remote [NOTFOUND=return] files\n";
        let sources = services_for(Some(config), Database::Gshadow);
        assert_eq!(names(&sources), [b"remote".as_slice(), b"files"]);
        assert_eq!(sources[0].action(Status::NotFound), Action::Return);
        assert_eq!(sources[0].action(Status::Unavailable), Action::Continue);
        assert!(has_database_line(Some(config), Database::Gshadow));
        assert_eq!(names(&services_for(None, Database::Gshadow)), [b"files"]);
        assert!(services_for(Some(b"gshadow:\n"), Database::Gshadow).is_empty());
        let mut called = 0;
        assert_eq!(
            lookup::<()>(
                &sources,
                |_| {
                    called += 1;
                    Answer::NotFound
                },
                None
            ),
            Answer::NotFound,
        );
        assert_eq!(called, 1);
    }

    #[test]
    fn missing_file_or_line_defaults_to_files() {
        assert_eq!(names(&services_for(None, Database::Passwd)), [b"files"]);
        assert_eq!(
            names(&services_for(Some(b"hosts: dns\n"), Database::Group)),
            [b"files"]
        );
    }

    #[test]
    fn networks_uses_its_own_policy_and_files_default() {
        assert_eq!(names(&services_for(None, Database::Networks)), [b"files"]);
        assert_eq!(
            names(&services_for(Some(b"hosts: dns\n"), Database::Networks)),
            [b"files"]
        );
        assert!(services_for(Some(b"networks:\n"), Database::Networks).is_empty());
        let sources = services_for(
            Some(b"networks: stale\nprotocols: other\nnetworks: remote [NOTFOUND=return TRYAGAIN=continue] files\n"),
            Database::Networks,
        );
        assert_eq!(names(&sources), [b"remote".as_slice(), b"files"]);
        assert_eq!(sources[0].action(Status::NotFound), Action::Return);
        assert_eq!(sources[0].action(Status::TryAgain), Action::Continue);
        assert_eq!(sources[0].action(Status::Success), Action::Return);
    }

    #[test]
    fn rpc_uses_its_own_policy_and_files_default() {
        assert_eq!(names(&services_for(None, Database::Rpc)), [b"files"]);
        assert_eq!(
            names(&services_for(Some(b"protocols: remote\n"), Database::Rpc)),
            [b"files"]
        );
        assert!(services_for(Some(b"rpc:\n"), Database::Rpc).is_empty());
        let sources = services_for(
            Some(b"rpc: stale\nprotocols: other\nrpc: remote [NOTFOUND=return TRYAGAIN=continue] files\n"),
            Database::Rpc,
        );
        assert_eq!(names(&sources), [b"remote".as_slice(), b"files"]);
        assert_eq!(sources[0].action(Status::NotFound), Action::Return);
        assert_eq!(sources[0].action(Status::TryAgain), Action::Continue);
        assert_eq!(sources[0].action(Status::Success), Action::Return);
    }

    #[test]
    fn aliases_uses_its_own_policy_and_files_default() {
        assert_eq!(names(&services_for(None, Database::Aliases)), [b"files"]);
        assert_eq!(
            names(&services_for(Some(b"passwd: compat\n"), Database::Aliases)),
            [b"files"]
        );
        assert!(line("aliases", "").is_empty());
        let sources = services_for(
            Some(b"aliases: remote [NOTFOUND=return TRYAGAIN=continue] files\n"),
            Database::Aliases,
        );
        assert_eq!(names(&sources), [b"remote".as_slice(), b"files"]);
        assert_eq!(sources[0].action(Status::NotFound), Action::Return);
        assert_eq!(sources[0].action(Status::TryAgain), Action::Continue);
        assert_eq!(sources[0].action(Status::Success), Action::Return);
    }

    #[test]
    fn compat_backends_have_independent_nis_defaults_and_configured_actions() {
        let unrelated = b"passwd: files\ngroup: remote\nshadow: compat\npasswd_compat: other\n";
        for (key, database) in [
            ("passwd_compat", Database::PasswdCompat),
            ("group_compat", Database::GroupCompat),
            ("shadow_compat", Database::ShadowCompat),
        ] {
            assert_eq!(names(&services_for(None, database)), [b"nis"]);
            assert!(line(key, "").is_empty());
            let sources = line(key, "remote [UNAVAIL=return TRYAGAIN=continue] files");
            assert_eq!(names(&sources), [b"remote".as_slice(), b"files"]);
            assert_eq!(sources[0].action(Status::Unavailable), Action::Return);
            assert_eq!(sources[0].action(Status::TryAgain), Action::Continue);
            assert_eq!(sources[0].action(Status::Success), Action::Return);
        }
        assert_eq!(
            names(&services_for(Some(unrelated), Database::PasswdCompat)),
            [b"other"]
        );
        assert_eq!(
            names(&services_for(Some(unrelated), Database::GroupCompat)),
            [b"nis"]
        );
        assert_eq!(
            names(&services_for(Some(unrelated), Database::ShadowCompat)),
            [b"nis"],
            "shadow_compat does not inherit passwd_compat"
        );
    }

    #[test]
    fn netgroup_uses_its_own_source_order_and_failure_actions() {
        assert_eq!(names(&services_for(None, Database::Netgroup)), [b"files"]);
        assert_eq!(
            names(&services_for(Some(b"passwd: sss\n"), Database::Netgroup)),
            [b"files"]
        );
        assert!(line("netgroup", "").is_empty());
        let services = services_for(
            Some(b"passwd: files\nnetgroup: missing [!SUCCESS=return] files\n"),
            Database::Netgroup,
        );
        assert_eq!(names(&services), [b"missing".as_slice(), b"files"]);
        assert_eq!(services[0].action(Status::Unavailable), Action::Return);
        assert_eq!(services[0].action(Status::NotFound), Action::Return);
    }

    #[test]
    fn netgroup_membership_stops_at_present_group_even_without_members() {
        let services = line("netgroup", "files [SUCCESS=continue] later");
        for entries in [Vec::<u8>::new(), vec![1]] {
            let mut calls = 0;
            let answer = lookup_netgroup_membership(&services, |_| {
                calls += 1;
                Answer::Found(entries.clone())
            });
            assert_eq!(answer, Answer::Found(entries));
            assert_eq!(calls, 1, "present groups stop membership source lookup");
        }
        let mut calls = 0;
        let answer = lookup(
            &services,
            |_| {
                calls += 1;
                Answer::Found(calls)
            },
            None,
        );
        assert_eq!(answer, Answer::Found(2));
        assert_eq!(calls, 2, "setnetgrent honours SUCCESS=continue");
    }

    #[test]
    fn netgroup_membership_honours_missing_and_unavailable_actions() {
        for (source, missing, expected_calls) in [
            ("first files", false, 2),
            ("first [UNAVAIL=return] files", false, 1),
            ("first [UNAVAIL=continue] files", false, 2),
            ("first [!SUCCESS=return] files", false, 1),
            ("first [NOTFOUND=return] files", true, 1),
            ("first [NOTFOUND=continue] files", true, 2),
        ] {
            let services = line("netgroup", source);
            for membership in [false, true] {
                let mut calls = 0;
                let query = |service: &Service| {
                    calls += 1;
                    if service.name() == b"files" {
                        Answer::Found(42)
                    } else if missing {
                        Answer::NotFound
                    } else {
                        Answer::Unavailable(38)
                    }
                };
                let answer = if membership {
                    lookup_netgroup_membership(&services, query)
                } else {
                    lookup(&services, query, None)
                };
                assert_eq!(calls, expected_calls, "{source}, membership={membership}");
                assert_eq!(matches!(answer, Answer::Found(42)), expected_calls == 2);
            }
        }
    }

    #[test]
    fn network_services_have_independent_sources_and_range_errors_stop() {
        assert_eq!(names(&services_for(None, Database::Services)), [b"files"]);
        assert_eq!(
            names(&services_for(Some(b"passwd: sss\n"), Database::Services)),
            [b"files"]
        );
        assert!(line("services", "").is_empty());
        let sources = line("services", "remote [TRYAGAIN=continue] files");
        let mut calls = 0;
        let answer: Answer<()> = lookup(
            &sources,
            |_| {
                calls += 1;
                Answer::BufferTooSmall
            },
            None,
        );
        assert_eq!(answer, Answer::BufferTooSmall);
        assert_eq!(calls, 1);
        let sources = line("services", "remote [SUCCESS=continue] files");
        let answer = lookup(
            &sources,
            |source| Answer::Found(source.name().to_vec()),
            None,
        );
        assert_eq!(answer, Answer::Found(b"files".to_vec()));
    }

    #[test]
    fn protocols_keep_their_own_sources_and_range_retry_contract() {
        assert_eq!(names(&services_for(None, Database::Protocols)), [b"files"]);
        assert_eq!(
            names(&services_for(
                Some(b"services: remote\n"),
                Database::Protocols
            )),
            [b"files"]
        );
        assert!(line("protocols", "").is_empty());
        let sources = services_for(
            Some(b"protocols: discarded\nservices: other\nprotocols: remote [TRYAGAIN=continue] files\n"),
            Database::Protocols,
        );
        assert_eq!(names(&sources), [b"remote".as_slice(), b"files"]);
        let mut calls = 0;
        let answer: Answer<()> = lookup(
            &sources,
            |_| {
                calls += 1;
                Answer::BufferTooSmall
            },
            None,
        );
        assert_eq!(answer, Answer::BufferTooSmall);
        assert_eq!(calls, 1, "ERANGE retries the selected protocol source");
        let sources = line("protocols", "remote [UNAVAIL=return] files");
        let answer: Answer<()> = lookup(&sources, |_| Answer::Unavailable(5), None);
        assert_eq!(answer, Answer::Unavailable(5));
    }

    #[test]
    fn secure_rpc_uses_its_own_measured_default_and_status_actions() {
        assert_eq!(
            names(&services_for(None, Database::Publickey)),
            [b"nis".as_slice(), b"nisplus"]
        );
        assert_eq!(
            names(&services_for(
                Some(b"passwd: files\ngroup: sss\n"),
                Database::Publickey
            )),
            [b"nis".as_slice(), b"nisplus"]
        );
        assert!(line("publickey", "").is_empty());
        let sources = line("publickey", "missing [UNAVAIL=return] files");
        let mut calls = Vec::new();
        let answer: Answer<()> = lookup(
            &sources,
            |service| {
                calls.push(service.name().to_vec());
                Answer::Unavailable(2)
            },
            None,
        );
        assert_eq!(calls, [b"missing".to_vec()]);
        assert_eq!(answer, Answer::Unavailable(2));
    }

    #[test]
    fn explicit_empty_line_has_no_sources() {
        assert!(services_for(Some(b"initgroups:\n"), Database::Initgroups).is_empty());
        let got: Answer<()> = lookup(&[], |_| panic!("no source"), None);
        assert_eq!(got, Answer::NotFound);
    }

    #[test]
    fn initgroups_falls_back_to_group_line() {
        let cfg = b"group: files sss\n";
        assert_eq!(
            names(&services_for(Some(cfg), Database::Initgroups)),
            [b"files".as_slice(), b"sss"]
        );
        let cfg = b"group: files sss\ninitgroups: files\n";
        assert_eq!(
            names(&services_for(Some(cfg), Database::Initgroups)),
            [b"files"]
        );
    }

    #[test]
    fn shadow_falls_back_to_passwd_line_but_group_does_not() {
        let cfg = b"passwd: sss files\n";
        assert_eq!(
            names(&services_for(Some(cfg), Database::Shadow)),
            [b"sss".as_slice(), b"files"]
        );
        assert_eq!(names(&services_for(Some(cfg), Database::Group)), [b"files"]);
        let cfg = b"passwd: sss files\nshadow: files\n";
        assert_eq!(
            names(&services_for(Some(cfg), Database::Shadow)),
            [b"files"]
        );
    }

    #[test]
    fn last_well_formed_line_wins_and_comments_are_stripped() {
        let cfg = b"passwd: files\npasswd: sss [bogus\npasswd: systemd files # sss\n";
        assert_eq!(
            names(&services_for(Some(cfg), Database::Passwd)),
            [b"systemd".as_slice(), b"files"]
        );
        let cfg = b"passwd: files sss\npasswd: [x\n";
        assert_eq!(
            names(&services_for(Some(cfg), Database::Passwd)),
            [b"files".as_slice(), b"sss"]
        );
    }

    #[test]
    fn source_kinds() {
        let s = line("passwd", "files compat sss systemd");
        let kinds: Vec<_> = s.iter().map(Service::kind).collect();
        assert_eq!(
            kinds,
            [
                SourceKind::Files,
                SourceKind::Module,
                SourceKind::Module,
                SourceKind::Module
            ]
        );
    }

    #[test]
    fn actions_parse_with_negation_and_case() {
        let s = line("group", "files [ !UNavail = REturn ] sss [SUCCESS=merge]");
        assert_eq!(s[0].action(Status::Success), Action::Return);
        assert_eq!(s[0].action(Status::NotFound), Action::Return);
        assert_eq!(s[0].action(Status::Unavailable), Action::Continue);
        assert_eq!(s[0].action(Status::TryAgain), Action::Return);
        assert_eq!(s[1].action(Status::Success), Action::Merge);
        assert_eq!(s[1].action(Status::NotFound), Action::Continue);
    }

    #[test]
    fn netgroup_return_status_obeys_negated_actions() {
        let default = line("netgroup", "module files");
        assert_eq!(default[0].return_action(), Action::Return);
        for status in ["SUCCESS", "NOTFOUND", "UNAVAIL", "TRYAGAIN"] {
            let positive = line("netgroup", &format!("module [{status}=continue] files"));
            assert_eq!(positive[0].return_action(), Action::Return);
            let negative = line("netgroup", &format!("module [!{status}=continue] files"));
            assert_eq!(negative[0].return_action(), Action::Continue);
            assert_eq!(negative[1].return_action(), Action::Return);
        }
        let reset = line(
            "netgroup",
            "module [!SUCCESS=continue] [!NOTFOUND=return] files",
        );
        assert_eq!(reset[0].return_action(), Action::Return);
    }

    #[test]
    fn default_order_returns_first_success() {
        let s = line("passwd", "files sss");
        let mut calls = Vec::new();
        let got = lookup(
            &s,
            |svc| {
                calls.push(svc.name().to_vec());
                Answer::Found(1)
            },
            None,
        );
        assert_eq!(got, Answer::Found(1));
        assert_eq!(calls, [b"files".to_vec()]);
    }

    #[test]
    fn notfound_continues_and_return_stops() {
        let s = line("passwd", "files sss");
        let got = lookup(
            &s,
            |svc| match svc.name() {
                b"files" => Answer::NotFound,
                _ => Answer::Found(7),
            },
            None,
        );
        assert_eq!(got, Answer::Found(7));
        let s = line("passwd", "sss [UNAVAIL=return] files");
        let got: Answer<i32> = lookup(
            &s,
            |svc| match svc.name() {
                b"sss" => Answer::Unavailable(2),
                _ => panic!("files must not run"),
            },
            None,
        );
        assert_eq!(got, Answer::Unavailable(2));
    }

    #[test]
    fn final_failure_is_reported_from_the_last_source() {
        let s = line("passwd", "sss files");
        let got: Answer<i32> = lookup(
            &s,
            |svc| match svc.name() {
                b"sss" => Answer::TryAgain(11),
                _ => Answer::NotFound,
            },
            None,
        );
        assert_eq!(got, Answer::NotFound);
    }

    #[test]
    fn buffer_too_small_stops_even_with_continue() {
        let s = line("passwd", "files [TRYAGAIN=continue] sss");
        let got: Answer<i32> = lookup(
            &s,
            |svc| match svc.name() {
                b"files" => Answer::BufferTooSmall,
                _ => panic!("sss must not run"),
            },
            None,
        );
        assert_eq!(got, Answer::BufferTooSmall);
    }

    type Grp = (&'static str, u32, Vec<&'static str>);

    fn merge_grp(held: &mut Grp, next: Grp) -> bool {
        if held.0 != next.0 || held.1 != next.1 {
            return false;
        }
        held.2.extend(next.2);
        true
    }

    #[test]
    fn group_merge_appends_members_of_matching_entries() {
        let s = line("group", "files [SUCCESS=merge] sss [SUCCESS=merge] files");
        let mut merge = merge_grp;
        let got = lookup(
            &s,
            |svc| match svc.name() {
                b"files" => Answer::Found(("g", 1, vec!["a"])),
                _ => Answer::Found(("g", 1, vec!["b"])),
            },
            Some(&mut merge),
        );
        assert_eq!(got, Answer::Found(("g", 1, vec!["a", "b", "a"])));
    }

    #[test]
    fn group_merge_discards_mismatch_but_keeps_merging() {
        let s = line("group", "files [SUCCESS=merge] sss [SUCCESS=merge] files");
        let mut merge = merge_grp;
        let got = lookup(
            &s,
            |svc| match svc.name() {
                b"files" => Answer::Found(("g", 9, vec!["c"])),
                _ => Answer::Found(("g", 4, vec!["x"])),
            },
            Some(&mut merge),
        );
        assert_eq!(got, Answer::Found(("g", 9, vec!["c", "c"])));
        // Default SUCCESS action after a mismatch: the held entry returns.
        let s = line("group", "files [SUCCESS=merge] sss files");
        let got = lookup(
            &s,
            |svc| match svc.name() {
                b"files" => Answer::Found(("g", 9, vec!["c"])),
                _ => Answer::Found(("g", 4, vec!["x"])),
            },
            Some(&mut merge),
        );
        assert_eq!(got, Answer::Found(("g", 9, vec!["c"])));
    }

    #[test]
    fn merge_held_entry_survives_a_later_miss_and_terminal_merge_returns() {
        let s = line("group", "files [SUCCESS=merge] sss");
        let mut merge = merge_grp;
        let got = lookup(
            &s,
            |svc| match svc.name() {
                b"files" => Answer::Found(("g", 1, vec!["a"])),
                _ => Answer::Unavailable(2),
            },
            Some(&mut merge),
        );
        assert_eq!(got, Answer::Found(("g", 1, vec!["a"])));
        let s = line("group", "files [SUCCESS=merge]");
        let got = lookup(&s, |_| Answer::Found(("g", 1, vec!["a"])), Some(&mut merge));
        assert_eq!(got, Answer::Found(("g", 1, vec!["a"])));
    }

    #[test]
    fn merge_without_merge_semantics_rejects_success_with_einval() {
        let s = line("passwd", "files [SUCCESS=merge] sss");
        let got = lookup(
            &s,
            |svc| match svc.name() {
                b"files" => Answer::Found(1),
                _ => panic!("passwd has no merge"),
            },
            None,
        );
        assert_eq!(got, Answer::Unavailable(22));
        let s_last = line("passwd", "files [SUCCESS=merge]");
        let got_last = lookup(&s_last, |_| Answer::Found(1), None);
        assert_eq!(got_last, Answer::Unavailable(22));
        let s_miss = line("passwd", "files [NOTFOUND=merge] sss");
        let got_miss: Answer<i32> = lookup(
            &s_miss,
            |svc| match svc.name() {
                b"files" => Answer::NotFound,
                _ => panic!("NOTFOUND=merge stops like return"),
            },
            None,
        );
        assert_eq!(got_miss, Answer::NotFound);
    }

    #[test]
    fn enumeration_and_initgroups_actions() {
        let s = line("group", "files [NOTFOUND=return SUCCESS=return] sss");
        assert!(!enumeration_advances(&s[0], Status::Success));
        assert!(!enumeration_advances(&s[0], Status::NotFound));
        assert!(enumeration_advances(&s[0], Status::Unavailable));
        assert!(enumeration_advances(&s[1], Status::NotFound));
        assert!(!initgroups_stops(&s[0], Status::Success, false));
        assert!(initgroups_stops(&s[0], Status::NotFound, false));
        assert!(!initgroups_stops(&s[1], Status::Unavailable, false));
        // An explicit initgroups line honours SUCCESS=return (the default).
        assert!(initgroups_stops(&s[0], Status::Success, true));
        assert!(initgroups_stops(&s[1], Status::Success, true));
        let s = line("initgroups", "files [SUCCESS=continue] sss");
        assert!(!initgroups_stops(&s[0], Status::Success, true));
    }

    #[test]
    fn database_line_presence() {
        let cfg = b"group: files sss\n";
        assert!(has_database_line(Some(cfg), Database::Group));
        assert!(!has_database_line(Some(cfg), Database::Initgroups));
        assert!(!has_database_line(None, Database::Group));
        assert!(has_database_line(
            Some(b"initgroups:\n"),
            Database::Initgroups
        ));
    }

    #[test]
    fn initgroups_dedup_moves_last_gid_into_dropped_slot_and_rechecks() {
        // Measured on glibc 2.39: base 4301, module {4302,4303,0}, then files
        // {4400,4303,10,29,44} -> 4301 4302 4303 0 4400 44 10 29.
        let mut g = vec![4301];
        append_initgroups_segment(&mut g, &[4302, 4303, 0]);
        append_initgroups_segment(&mut g, &[4400, 4303, 10, 29, 44]);
        assert_eq!(g, [4301, 4302, 4303, 0, 4400, 44, 10, 29]);
        // files {0,4400,4303,10,4302}: the swapped-in 4302 is checked too.
        let mut g = vec![4301];
        append_initgroups_segment(&mut g, &[4302, 4303, 0]);
        append_initgroups_segment(&mut g, &[0, 4400, 4303, 10, 4302]);
        assert_eq!(g, [4301, 4302, 4303, 0, 10, 4400]);
        // Duplicates inside one segment are kept.
        let mut g = vec![1];
        append_initgroups_segment(&mut g, &[2, 2]);
        assert_eq!(g, [1, 2, 2]);
    }

    #[test]
    fn status_from_raw_module_values() {
        assert_eq!(Status::from_raw(1), Status::Success);
        assert_eq!(Status::from_raw(0), Status::NotFound);
        assert_eq!(Status::from_raw(-1), Status::Unavailable);
        assert_eq!(Status::from_raw(-2), Status::TryAgain);
        assert_eq!(Status::from_raw(2), Status::Unavailable);
    }
}
