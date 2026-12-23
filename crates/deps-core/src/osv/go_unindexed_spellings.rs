//! Published spellings the Go modules index does not list (#2619).
//!
//! The index names only modules the Go vulnerability database has an entry for, while OSV.dev
//! also holds advisories from other sources, under spellings of their own. [`SPELLINGS`] is every
//! Go package name in the OSV export that has an uppercase letter and whose exact spelling is not
//! in the index, as of 2026-12-22. Names published later are not covered until the list is
//! regenerated:
//!
//! ```sh
//! curl -sSO https://osv-vulnerabilities.storage.googleapis.com/Go/all.zip
//! curl -sSO https://vuln.go.dev/index/modules.json
//! python3 -I -c '
//! import json, zipfile
//! listed = {m["path"] for m in json.load(open("modules.json"))}
//! names = set()
//! with zipfile.ZipFile("all.zip") as export:
//!     for member in export.namelist():
//!         for affected in json.loads(export.read(member)).get("affected", []):
//!             package = affected.get("package", {})
//!             name = package.get("name", "")
//!             if package.get("ecosystem") == "Go" and name != name.lower() and name not in listed:
//!                 names.add(name)
//! print("".join(f"    \"{name}\",\n" for name in sorted(names)), end="")
//! '
//! ```

/// Sorted by byte order, without duplicates.
pub(super) const SPELLINGS: [&str; 22] = [
    "Traefik",
    "github.com/BishopFox/sliver",
    "github.com/BufferZoneCorp/config-loader",
    "github.com/BufferZoneCorp/go-envconfig",
    "github.com/BufferZoneCorp/go-metrics-sdk",
    "github.com/BufferZoneCorp/go-retryablehttp",
    "github.com/BufferZoneCorp/go-stdlib-ext",
    "github.com/BufferZoneCorp/go-stdlog",
    "github.com/BufferZoneCorp/go-weather-sdk",
    "github.com/BufferZoneCorp/grpc-client",
    "github.com/BufferZoneCorp/log-core",
    "github.com/BufferZoneCorp/net-helper",
    "github.com/Consensys/gnark-crypto",
    "github.com/HFO4/cloudreve",
    "github.com/Kava-Labs/kava",
    "github.com/KubeOperator/KubeOperator",
    "github.com/MichaelMure/git-bug",
    "github.com/MontFerret/ferret",
    "github.com/Xhofe/alist",
    "github.com/Yubico/yubihsm-connector",
    "github.com/cilium/ciliumCilium",
    "github.com/lin-snow/Ech0",
];

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn list_is_sorted_unique_and_only_holds_names_with_an_uppercase_letter() {
        assert!(SPELLINGS.array_windows().all(|[a, b]| a < b));
        assert!(
            SPELLINGS
                .iter()
                .all(|name| name.bytes().any(|byte| byte.is_ascii_uppercase()))
        );
    }
}
