//! Path prefix filter for the `openat` probe.

use kernelwatch_common::{MAX_PREFIXES, PREFIX_LEN, PrefixError, encode_prefix};

pub const DEFAULT_PREFIXES: &[&str] = &[
    "/etc/shadow",
    "/etc/gshadow",
    "/etc/sudoers",
    "/etc/ssh/ssh_host_",
    "/root/.ssh/",
    "/var/run/secrets/kubernetes.io/serviceaccount/",
    "/run/secrets/kubernetes.io/serviceaccount/",
    "/etc/kubernetes/",
    "/var/lib/kubelet/",
];

#[derive(Debug, thiserror::Error, PartialEq, Eq)]
pub enum FilterError {
    #[error("path prefix is empty")]
    Empty,
    #[error("path prefix {0:?} is longer than {PREFIX_LEN} bytes")]
    TooLong(String),
    #[error("path prefix {0:?} contains a NUL byte")]
    Nul(String),
    #[error("{0} path prefixes given, the filter map holds at most {MAX_PREFIXES}")]
    TooMany(usize),
}

/// One entry of the kernel LPM trie.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct FilterEntry {
    pub prefix: String,
    pub prefix_bits: u32,
    pub data: [u8; PREFIX_LEN],
}

#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct PathFilter {
    entries: Vec<FilterEntry>,
}

impl PathFilter {
    pub fn new<I, S>(prefixes: I) -> Result<Self, FilterError>
    where
        I: IntoIterator<Item = S>,
        S: AsRef<str>,
    {
        let mut list: Vec<String> = prefixes
            .into_iter()
            .map(|s| s.as_ref().to_owned())
            .collect();
        list.sort();
        list.dedup();
        if list.len() > MAX_PREFIXES as usize {
            return Err(FilterError::TooMany(list.len()));
        }
        let entries = list
            .into_iter()
            .map(|prefix| match encode_prefix(prefix.as_bytes()) {
                Ok((prefix_bits, data)) => Ok(FilterEntry {
                    prefix,
                    prefix_bits,
                    data,
                }),
                Err(PrefixError::Empty) => Err(FilterError::Empty),
                Err(PrefixError::TooLong) => Err(FilterError::TooLong(prefix)),
                Err(PrefixError::ContainsNul) => Err(FilterError::Nul(prefix)),
            })
            .collect::<Result<_, _>>()?;
        Ok(Self { entries })
    }

    pub fn defaults() -> Self {
        Self::new(DEFAULT_PREFIXES).expect("default prefixes are valid")
    }

    pub fn entries(&self) -> &[FilterEntry] {
        &self.entries
    }

    /// Userspace mirror of the kernel lookup: the longest matching prefix.
    pub fn matches(&self, path: &str) -> Option<&str> {
        let path = path.as_bytes();
        self.entries
            .iter()
            .filter(|e| path.starts_with(&e.data[..(e.prefix_bits / 8) as usize]))
            .max_by_key(|e| e.prefix_bits)
            .map(|e| e.prefix.as_str())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn default_filter_matches_sensitive_paths_only() {
        let f = PathFilter::defaults();
        assert_eq!(f.matches("/etc/shadow"), Some("/etc/shadow"));
        assert!(
            f.matches("/var/run/secrets/kubernetes.io/serviceaccount/token")
                .is_some()
        );
        assert_eq!(f.matches("/etc/hosts"), None);
        assert_eq!(f.matches("/etc/sha"), None);
    }

    #[test]
    fn builds_sorted_deduplicated_entries() {
        let f = PathFilter::new(["/b", "/a", "/b"]).unwrap();
        let got: Vec<_> = f
            .entries()
            .iter()
            .map(|e| (e.prefix.as_str(), e.prefix_bits))
            .collect();
        assert_eq!(got, [("/a", 16), ("/b", 16)]);
    }

    #[test]
    fn longest_prefix_wins() {
        let f = PathFilter::new(["/etc/", "/etc/shadow"]).unwrap();
        assert_eq!(f.matches("/etc/shadow-"), Some("/etc/shadow"));
        assert_eq!(f.matches("/etc/passwd"), Some("/etc/"));
    }

    #[test]
    fn enforces_map_limits() {
        assert_eq!(PathFilter::new([""]), Err(FilterError::Empty));
        assert!(matches!(
            PathFilter::new(["a".repeat(65)]),
            Err(FilterError::TooLong(_))
        ));
        assert!(matches!(
            PathFilter::new(["/a\0"]),
            Err(FilterError::Nul(_))
        ));
        let many: Vec<String> = (0..=MAX_PREFIXES).map(|i| format!("/p{i}")).collect();
        assert_eq!(PathFilter::new(many), Err(FilterError::TooMany(65)));
    }
}
