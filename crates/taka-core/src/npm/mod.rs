//! JavaScript packages used by npm and pnpm.

use std::path::Path;

use crate::ecosystem::{Ecosystem, Net};
use crate::fetch::SourceError;
use crate::model::{Dated, Dependency, EcosystemId, NO_RELEASE_DATE, Release, Signal};
use crate::version::VersionOrder;

pub struct Npm;

impl Ecosystem for Npm {
    fn id(&self) -> EcosystemId {
        EcosystemId::Npm
    }

    fn matches(&self, _path: &Path) -> bool {
        false
    }

    fn extract(&self, _path: &Path, _content: &str) -> Result<Vec<Dependency>, String> {
        Ok(Vec::new())
    }

    fn parse_arg(&self, _arg: &str) -> Option<Dependency> {
        None
    }

    fn version_order(&self) -> VersionOrder {
        VersionOrder::Semver
    }

    fn osv_ecosystem(&self) -> Option<&'static str> {
        Some("npm")
    }

    fn versions(&self, _dep: &Dependency, _net: &Net) -> Result<Vec<Release>, SourceError> {
        Err(SourceError::Unexpected("registry not read yet".into()))
    }

    fn date(&self, _dep: &Dependency, _version: &str, _net: &Net) -> Signal<Dated> {
        Signal::Unknown(NO_RELEASE_DATE.into())
    }

    fn rewrite(
        &self,
        _dep: &Dependency,
        _line: &str,
        _version: &str,
        _pin: Option<&str>,
    ) -> Result<String, String> {
        Err("taka does not write this file yet".into())
    }
}
